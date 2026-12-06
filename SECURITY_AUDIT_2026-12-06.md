# Argus-Sentinel Security Audit — 2026-12-06

Scope: full repository at `main` = `2f6811c`, all 17 remote branches (history checks), the GitHub repository `Ayaan1911/Argus-Sentinel`, and a live, isolated, loopback-only copy of the self-hosted stack built from the current tree. This pass **only reports**. Nothing was fixed.

## Executive summary

**No. In its current state this project should not be called "secure" on a resume, and the self-hosted mode is not safe to run on a reachable host.** The public **demo-mode target lock holds up**. Every demo code path re-checked in this pass permits only `juice-shop`, and the worker has no outbound network. The scanner subprocess layer is free of shell injection, and the git history contains no real secrets.

Three things stand between "careful demo" and "secure tool":

1. **The self-hosted "API-key auth" is not a secret boundary.** `scripts/setup.sh` copies the private `API_KEY` into `VITE_API_KEY`, and Vite compiles it into the JavaScript bundle. A canary build confirmed this. The default Compose file serves that frontend, the API, and the deliberately vulnerable Juice Shop on **all interfaces** (`0.0.0.0`). Anyone who can reach port 5173 can read the key and drive the scanner from your machine. On a cloud VM, where Docker bypasses host firewalls such as ufw, that means anyone on the internet.
2. **The headline feature, risk scoring, mis-scores every Nuclei vulnerability.** The reasoning engine reads `severity` from the top level of the record, but Nuclei puts it in `info.severity`. Every Nuclei finding (critical, high or low) is stored as **1.0 / informational** with confidence **1.0 / "confirmed"**. This was confirmed against the real parser and a real scan. A test fixture hides the bug by adding a top-level `severity` key that real Nuclei output never has.
3. **The bundled scanner binaries are 2024-era builds.** They are compiled with Go 1.21 and 1.22 and parse attacker-controlled HTTP, TLS and DNS responses by design. Trivy reports 53 (httpx), 73 (nuclei) and 57 (subfinder) HIGH/CRITICAL issues, including CRITICAL Go `crypto/tls` CVE-2025-68121. The containers also run as root.

**Totals: 39 findings — 0 CRITICAL, 4 HIGH (AS-1, SC-1, DI-1, CL-1), 19 MEDIUM, 16 LOW.** A follow-up pass found one more HIGH that this report missed: AS-16, Nuclei sending active attack payloads. It is now fixed; see "Correction" below. **Status update, later passes on this branch:** CL-1, AS-1, DI-1, SC-1, SC-2 and DI-2 are fixed; a fourth pass fixed AS-2, AS-4, AS-5 and AS-8 and the scan-time part of AS-3 (rebinding inside a scanner's own lookup is still open); see each finding's Status line. A third pass found and fixed DH-1 (MEDIUM): findings stored and served content taken from targets.

The SC-1 pass also fixed intelligence-library mismapping that this report did not list. `processor.py` scored Nuclei findings on generic tags (`exposure`, `config`, `misconfig`), with ties broken by load order. Of the 3,183 loaded templates:
- 1,178 got directory-listing guidance;
- 377 got missing-security-headers guidance;
- 254 got CI/CD-config guidance, including Juice Shop's Prometheus `/metrics` finding.

Matching now uses only tags distinctive to one entry. The SSH and Apache fallbacks no longer fire on substrings or the broad `apache` tag. Technology lookup now also matches the names httpx reports (`Apache HTTP Server`, `Apache Tomcat`).

None of these is a remote unauthenticated compromise of a properly deployed **demo**, so nothing here is rated CRITICAL. However, finding 1 becomes "exploitable now" the moment the default self-hosted stack runs on any network you don't fully trust. Treat it as **urgent before anyone follows the README on a VPS**. The repository itself also lacks basic public-project controls: no branch protection on `main`, Dependabot disabled, and no `SECURITY.md`.

---

## Correction (2026-12-06, follow-up pass): the scanner was not passive

**What this report got wrong.** This report treated Argus's Nuclei stage as a non-intrusive recon step. The A1 inventory lists `-dr` and `-no-interactsh` as Nuclei's safety controls, and no finding questions what the templates send. That was an assumption. It was never checked against the templates the app's tag filter actually loads, and it was wrong.

**AS-16 [HIGH] `backend/app/scanners/nuclei.py` (the `-tags exposure,misconfig,tech` argv) — Nuclei loaded and sent active attack-payload templates.**
- **Status: fixed and verified** on this branch in the follow-up pass, with the residuals listed below.
- **Description:** `-tags` loads every template that carries *any* listed tag. Many exploit templates are also tagged `misconfig` or `exposure`, so they ran on every scan, including the scans of scanme.nmap.org in the two earlier passes of this audit.
  - Of the 3,302 templates loaded, 93 also carried `sqli`, `xss`, `ssrf`, `rce`, `lfi` or `intrusive` (46 intrusive, 16 rce, 16 lfi, 10 xss, 6 ssrf, 4 sqli; the counts overlap).
  - Example: `sitemap-sql-injection` sends `POST /sitemap.xml?offset=1;SELECT IF((SLEEP(6)),1,2356)#`.
  - This contradicts the project's passive-only design, and it is a legal and authorization risk for anyone who points Argus at a host they may recon but not attack.
- **How confirmed (measured, not assumed):**
  1. `nuclei -tl` with the app's exact filters in the worker (nuclei v3.3.9, templates v10.5.4) listed 3,302 templates. Grepping each template's `tags:` line found the 93 above.
  2. The app's exact argv was run against Juice Shop with `-debug-req`, which dumps every request sent, and `-nmhe` so every template really fired. The dump was then searched for payload signatures.
     - **Before:** 5,679 requests from 2,084 templates, including:
       - SQLi `SLEEP()`/`UNION SELECT` payloads (`sitemap-sql-injection`)
       - `<script>` injection probes (`aem-xss-childlist`, `CVE-2007-2449`)
       - Apache path-traversal exploits (`CVE-2021-41773`, `CVE-2021-42013`)
       - cloud-metadata open-proxy/SSRF requests (`metadata-service-*`)
- **Fix applied:**
  - The argv now passes `-etags` with 16 tags: `intrusive,sqli,xss,ssrf,rce,lfi,oast,redirect,traversal,injection,poisoning,fileupload,file-upload,upload,lfr,metadata`. The tag names were taken from the real template set; `-etags` overrides `-tags` (checked in `nuclei -help`).
  - The last two tags (`lfr`, `metadata`) were added after the request dump showed traffic that the first 14 tags missed.
  - `backend/tests/test_scanners.py::test_nuclei_excludes_active_payload_tags` guards the argv.
- **After the fix:**
  - `nuclei -tl` lists **3,195** templates (107 fewer). None of them carries an excluded tag.
  - Request dump: 5,324 requests from 1,990 templates. It contains **zero** SQLi, `<script>` injection, command-injection, JNDI/template-injection or cloud-metadata payloads.
  - A real scan through the API completed with the new argv (5,695 planned requests, down from 5,720).
- **Residuals closed in a second follow-up pass (same day).** Six templates were attack-shaped by behavior but untagged, so `-etags` could not catch them. They are now excluded by ID with `-eid`:
  - four traversal-style file reads: `CVE-2021-26294`, `ecology-info-leak`, `web-config` (`/../../web.config`) and `prometheus-log` (`;/../`)
  - `waf-detect`, which sent one `<script>alert(1)</script>` probe
  - `honeypot-detect`, which sent one request containing `../etc/passwd` and `updatexml(...)`

  `test_scanners.py::test_nuclei_excludes_attack_shaped_template_ids` guards the list.
- **Final state, measured:**
  - `nuclei -tl` lists **3,189** templates: 3,302 → 3,195 after the tag exclusion, then 3,189 after the ID exclusion.
  - Request dump with the final argv: 5,315 requests from 1,984 templates. The six excluded IDs sent **0** requests. There are no SQLi, `<script>`, traversal-exploit, command-injection, JNDI or cloud-metadata payloads.
    - **Correction (SC-1 pass, 2026-12-06): the traversal part of this claim was wrong.** The search only caught `../` file reads. Re-running the same dump on the old engine, and sweeping every request line for `..`, found 9 templates still sending path-traversal exploits:
      - nginx alias off-by-slash (`git-config-nginxoffbyslash`, `GET /images../.git/config`);
      - `..;/` and `/%20../` auth-bypass and file-read paths (`tomcat-scripts`, `aem-crx-bypass`, `aem-secrets`, `caucho-resin-info-disclosure`, `zhiyuan-oa-unauthorized`, `hikvision-env`, `java-melody-exposed`);
      - a `FilePath=../` read (`jinhe-oa-c6-upload-lfi`).

      Their only tags are `exposure`, `misconfig` and `vuln`. All 9 are now excluded by ID; see SC-1.
- **What remains, judged not attack traffic:**
  - `wp-sym404` requests a fixed directory-listing path that happens to contain `etc/passwd`. It is not a traversal.
  - A few CORS, Host-header and autodiscover checks put an `oast.pro` hostname in a header or parameter. Interactsh is off, so nothing calls back.
- **Passive-scope pass (2026-12-06, after SC-1): rule written down, every loaded template re-read against it.**
  - **The rule** (CLAUDE.md, "Nuclei passive scope"): Argus only observes. A template is excluded if its requests try to exploit, bypass a control, trick the server into reading or reaching something it shouldn't, inject attack-shaped input, or change state. It is judged by what the template sends, not by its tags or a payload list. The one list of exclusions, each with a reason, is `EXCLUDE_TAGS` and `EXCLUDE_IDS` in `nuclei.py`.
  - **AEM:** `aem-gql-servlet` and `aem-default-get-servlet`, kept last pass as "selector syntax", are excluded. Their `///` and `;%0a` paths exist to slip past the AEM dispatcher. Seven more AEM templates used the same tricks (`.;%0aa.css`, `///`, `;x=`) and are excluded too, among them `aem-querybuilder-bypass`, which asks for password hashes.
  - **Method:** each of the 3,183 loaded templates was parsed (method, path, raw request, headers, body, payload lists, TCP and JavaScript inputs). The 686 that were not a plain fixed-path GET were read individually.
  - **Result:** 94 more template IDs excluded, plus the `default-login` tag (30 templates). Argus now loads 3,059 templates (was 3,183). The failures by kind:
    - path tricks to get past filters (`%2e`, `;`, `///`, `%00`, `_method` and `X-HTTP-Method-Override` overrides);
    - spoofed `X-Forwarded-For: 127.0.0.1` or `Host: localhost`;
    - crafted session or auth tokens;
    - injection payloads (a code-injection string, Solr parameter injection, a Fastjson `@type` probe, a null-byte path);
    - memory over-read triggers (Citrix Bleed 1 and 2, CVE-2026-3055, Securepoint);
    - logins with any credentials (default, hard-coded, guest, blank, anonymous; Postgres, TiDB, ClickHouse, VNC, SMB null session);
    - requests that change state (creating or deleting users, registering accounts and devices, a password change and a password reset, a backup, a cache PURGE, a debugger command);
    - requests that reach elsewhere (open HTTP and SOCKS proxy checks, imgproxy fetching an outside image, 16 templates that try a secret found on the target against GitHub, Stripe, Slack and others).

    Notably, `nacos-create-user` creates and deletes a user while tagged `instrusive` (sic), so the `intrusive` exclusion never caught it.
  - **Kept, with the reasoning:**
    - Reading a page, file or endpoint in its normal form passes, even when the answer is sensitive: that is the finding.
    - Read-only status calls on an interface that answers without a login also pass: Redis `INFO`, memcached `stats`, SAP `GetVersionInfo`, GraphQL introspection and fingerprinting, `web3_clientVersion`.
    - CORS checks that send a foreign `Origin` pass: they read the server's policy and cause nothing server-side.
    - `azure-domain-tenant` passes: it asks Microsoft, not the target, which tenant owns the domain.
  - **Repeatable check:** `scripts/check_passive_scope.py` runs Nuclei with the production argv against Juice Shop through a logging proxy that *is* the target, so even raw requests that ignore `-proxy` are captured. It checks every request for injection, traversal (`../`, `..;/`, `/%20../` and others), cloud-metadata hosts, filter-bypass paths and spoofed headers, credentials, state-changing methods and other hosts. It fails on any hit not on its three-entry allowlist (`wp-sym404`, `cloudfoundry-detect`, `azure-domain-tenant`, each with its reason).
    - Final run: 4,675 HTTP requests captured, every one within scope; 13 matches, the same templates as a production scan. A direct `-debug-req` run dumped 4,684 HTTP requests of 5,018 sent; the rest are TCP, SSH and other non-HTTP probes, outside what an HTTP proxy can see.
    - CONTRIBUTING.md makes the check required after any Nuclei, template or flag change.
  - **Side effect on the library:** the `default_credentials` entry is now matched by no loaded template (it was fed by the `default-login` family). The entry is kept pending a decision. *Resolved below.*
- **Rule refinement and static template check (2026-12-06, second pass).**
  - **The refined rule** (CLAUDE.md): a database or service that answers without a login may be shown to be open with status or version information only. Reading what it stores is excluded: database and table names, logs, keys, records, files, camera images. Also allowed: querying third parties about the target (OSINT such as the Microsoft tenant lookup), and CORS checks that only send a foreign `Origin` header.
  - **Database and service checks, template by template.**
    - Kept, because they only prove open access:
      - Redis `INFO`, memcached `stats`, Manticore `SHOW STATUS`;
      - Docker `/_ping` and `/version`, etcd `/v3/auth/status` and `/members`, Consul health, ChromaDB heartbeat, Qdrant telemetry, CockroachDB `_status/nodes`;
      - SAP `GetVersionInfo`, the MySQL and TiDB handshake, the SSH handshake, EPMD names, Dubbo `help`, Ganglia's XML status dump;
      - the metrics and exporter endpoints.
    - 30 templates excluded for reading stored contents, among them:
      - database and table names: InfluxDB, ClickHouse and GreptimeDB `SHOW DATABASES`/`SHOW TABLES`;
      - logs: MongoDB `getLog`, Loki labels;
      - stored data: ZooKeeper `getChildren /`, etcd `/v2/keys/` and roles, Elasticsearch `_cat/indices` and `_all/_search`, CouchDB `_config`;
      - listings: Couchbase buckets, Chroma, Qdrant and Meilisearch collections, Docker containers, images and registry catalog, kubelet pods;
      - Mongo Express `system.users` and Grafana users and data sources.
    - The static check then added 7 more: Ethereum `txpool_content`, five SAPControl log, environment and config-file reads, and Salesforce Aura Contact records.
    - `brickcom-camera-unauth-snapshot` is now excluded by ID, with the reason "downloads a camera image", not only through the shared `default-login` tag.
  - **Scope of the refinement, as applied:** it covers databases and infrastructure services (data stores, caches, brokers, container and cluster APIs, monitoring stores). *Extended in the third pass, see "Passive scope extended to web applications" below:* web-application record queries are now excluded too.
  - **Static template check:** `scripts/check_passive_scope.py --static` reads the YAML of every template the production flags select and flags red-flag features:
    - methods other than GET/HEAD/OPTIONS, and cache PURGE;
    - credentials, and login or registration flows over HTTP, TCP and JavaScript;
    - payloads, fuzzing and attack blocks, and attack-shaped payload values;
    - spoofed headers, and requests to other hosts;
    - intrusive-like tags, misspellings included.

    A flagged template must be excluded or listed in `scripts/passive_scope_reviewed.json` with the flags reviewed and why it passes. A new flag on a reviewed template fails the check.
    - First run: 4 more templates fail the rule and are excluded: the Thinfinity password-change endpoint, the SmartSearchWP crafted key, `oauth2-detect`'s placeholder token exchange, and Nacos's empty-token form. Together with the 7 stored-content reads above, that is 11 found by this check.
    - Final run: 3,305 templates selected, 3,018 loaded. Of the flagged templates, 182 are excluded and 360 reviewed (289 of them only for fixed-value payload lists, each checked against the attack patterns). No problems.
    - Exclusions now total 17 tags and 151 IDs.
  - **Request-dump check, re-run:** 4,632 HTTP requests captured, all within scope; 13 matches, the same templates as a production scan.
  - **`default_credentials` outcome:** six loaded, passive panel templates belong to products whose default credentials are publicly documented (each has a `default-login` template in the excluded family). They are `alfresco-detect`, `ambari-exposure`, `fatpipe-mpvpn-panel`, `fatpipe-warp-panel`, `polycom-hdx-web-exposure` and `showdoc-panel`.
    - The entry was reworked to "Exposed Login Panel With Known Default Credentials", matched on those exact template IDs through a new `nuclei_template_ids` field, checked before tags.
    - Its guidance tells the owner to confirm on the system that the defaults were changed. Argus never tries them.

### Passive scope extended to web applications (2026-12-06, third pass)

- **The rule, as added to CLAUDE.md:** for web applications, fetching a fixed resource the server publishes at a URL (files such as `.env` or `.git`, pages, metrics, status endpoints) is observation and allowed. Sending a query or action that pulls records from the application's data store is reading stored contents and excluded: GraphQL queries listing users, WordPress AJAX actions returning records, and user-data APIs (Discourse, Zulip, GitLab GraphQL, SiYuan publish).
- **Applied template by template.**
  - Reviewed: 387 loaded templates whose requests look like API, AJAX, GraphQL, RPC, export or search calls, plus 119 more API-shaped ones the first filter missed.
  - Fixed resources stay: `.env` and config files, version, status, health and metrics endpoints, GraphQL introspection and engine fingerprints, settings pages, installers, `phpinfo`.
- **161 templates excluded, each with its reason in `EXCLUDE_IDS`:**
  - 136 that query an application's data store for records. Examples: user and account lists (GitLab, Zulip, Jenkins, Casdoor, EasyCVR, Gerrit); WordPress AJAX and REST reads of orders, users, posts, bookings and logs; Discourse private fields, revisions and user actions; SiYuan publish reads; repository, project and issue lists; Kubernetes API listings and secrets; log and history queries; database dumps and backups.
  - 25 that the review found breaking the rule's other clauses: forged JWTs and tokens, guest or default-credential logins, path and parameter tricks that bypass access control, and requests built to force errors.
  - Their 26 entries were removed from `scripts/passive_scope_reviewed.json`, which had passed them as normal-form reads.
- **Result:**
  - 2,857 templates load, down from 3,018; exclusions total 17 tags and 312 IDs.
  - Static check: 208 flagged templates excluded, 334 reviewed, no problems.
  - Request dump: 4,349 HTTP requests captured, all in scope, the same 13 matches.
  - Real Juice Shop scan: 15 findings and 13 Nuclei matches, with the same titles, scores and guidance as the last pass. None of the 161 matched Juice Shop before.

### Nuclei v3.3.9 host-error skipping misbehaves (found in the follow-up pass)

- **The behavior:** Nuclei's host-error cache treats different ports of one host as one target. A single "connection refused" on any other port marks the scanned target "unresponsive permanently", whatever `-mhe` is set to. Example: a template probing `juice-shop:8081` ended the `juice-shop:3000` scan.
- **Before:** Nuclei exited 0 and the stage reported `success`, so the scans were silently incomplete. Real API scans sent 267–1,283 of ~5,700 planned requests and returned 0–2 findings. A complete run returns 13.
- **The fix:** the argv now passes `-nmhe`, which turns host skipping off entirely. The 900 s stage timeout is the backstop.
- **After:** three consecutive real API scans of Juice Shop each completed in about 2 minutes of Nuclei time with the same 13 template matches. None reported an early stop.
- **The safety net kept:** the stage still compares requests sent with requests planned (from Nuclei's `-stats`) and reports `stopped early` if under 90 % were sent.
- **Revisit with SC-1:** after the scanner upgrade, check whether a newer Nuclei build counts host errors per port. If it does, a real per-host cap may be worth reinstating.
- **Re-tested on v3.11.1 (SC-1 pass): fixed upstream, `-nmhe` kept.**
  - **Without `-nmhe`:** two runs against Juice Shop each logged `Skipped juice-shop:5814 from target list as found unresponsive permanently` (the dead port only), then finished the `:3000` scan: 13 matches, 100 %, 5,353–5,359 of 5,330 planned requests sent.
  - **With `-nmhe`:** a run against an unresponsive address (`192.0.2.1`, RFC 5737 TEST-NET) took 1:56 (7,839 errors), about 13 % of the 900 s stage timeout.
  - **Decision:** per-host skipping would save little, so no per-host error cap was reinstated. The stopped-early safety net remains.

## DH-1 (2026-12-06, third pass): scanner output was stored and shown with content taken from targets

**DH-1 [MEDIUM] `backend/app/scanners/nuclei.py`, `nmap.py`, `processor.py`; `frontend/src/pages/FindingDetail.jsx` — Findings stored what was exposed, not just proof that it was.**
- **What was stored:**
  - Nuclei: the whole JSONL record went into `findings.raw_data`. That includes the full `request` and `response`, `extracted-results` and `curl-command`; responses ran up to 26 KB in the local database. A match on an exposed `.env` therefore kept the secrets in it.
  - nmap: every script's output went into `raw_data["scripts"]`. `fingerprint-strings` holds raw service responses (up to 1.4 KB locally).
  - httpx: no bodies or headers (`-irr`/`-irh` are not passed). It keeps the page title, server name, tech names, sizes and IPs.
- **Where it was shown:** `FindingRead.raw_data` is returned by `GET /scans/{id}`, `/findings/scan/{id}` and `/findings/{id}`, and the finding page's "Raw Scanner Output" panel prints it. In demo mode the same endpoints serve demo scans to anonymous visitors (demo targets are locked to Juice Shop).
- **Impact:** Argus became a second copy of any secret it found, kept in Postgres, its backups and every API response. Anyone with UI or API access could read it.
- **Fix:**
  - `processor.stored_raw_data()` runs on every finding before it is saved. For Nuclei it keeps `template-id`, `info`, `matched-at`, `matcher-name`, `timestamp` and the location fields (`type`, `host`, `ip`, `port`, `scheme`, `url`). For nmap it drops `scripts`. The auth signals are already parsed from the scripts at scan time.
  - Scoring, correlation, diff and `scripts/rescore_nuclei_findings.py` read only kept fields. The SSH and Apache fallbacks still see the response, because they run before the strip.
  - No masked snippet is kept. The matcher name and matched URL already say what was found.
  - `scripts/strip_scanner_content.py` rewrites findings already stored, through the same function. It is idempotent and does a dry run unless given `--apply`. On the local databases it stripped 114 of 123 findings (main) and 16 of 18 (demo check); second runs changed 0. The README tells existing installs to run it.
- **Test:** `backend/tests/test_stored_evidence.py` runs a real-shaped `generic-env` match whose response, extracted values and curl command hold a fake AWS key pair, plus nmap `fingerprint-strings` holding the same `.env`, through the real parsers, processor, correlation and Postgres. The key appears nowhere in the `findings` or `scans` rows, nor in 11 API responses. The test fails on the database check when the strip is removed.
- **Verified live:** in a real Juice Shop scan, no stored field and none of the 23 API responses for it contain request, response, curl, extracted or script content. The finding page's raw panel shows only the kept fields.
- **Status: Fixed.**

## Part A — Current reality

### A1. Inventory (verified by reading the code in this pass)

| Area | What it actually does today | Notes not obvious from file names |
|---|---|---|
| `backend/app/main.py` | FastAPI app, CORS, request logging, error handlers, `/health`, mounts the 3 routers behind `verify_api_key` | `/docs`, `/redoc` and `/openapi.json` are enabled unless `ENVIRONMENT == "production"`. `init_db()` runs `Base.metadata.create_all` at startup *in addition to* Alembic. |
| `backend/app/config.py` | pydantic-settings; `DEMO_MODE` swaps the accepted key to `DEMO_API_KEY` | Insecure defaults (`change-me-in-production`) with no startup check. `SECRET_KEY` is defined but **never used** anywhere. |
| `backend/app/dependencies/auth.py` | Constant-time compare of the `X-API-Key` header against the active key | Single shared key; no users or sessions. |
| `backend/app/rate_limit.py` | slowapi; demo mode keys by client IP, self-hosted mode keys by API key | In-memory storage; applied only to `POST /scans/`. |
| `backend/app/routers/scans.py` | Create, list, history, get, status, diff, delete; dashboard aggregates; demo daily ceiling in Redis; demo visibility filter `_visible()` | Reuses an in-flight or 24 h-fresh scan of the same target instead of creating a new one. Delete is disabled in demo mode. |
| `backend/app/routers/findings.py` | Paginated findings, single finding, per-scan summary | Every query is demo-filtered. |
| `backend/app/routers/intelligence.py` | Read-only library browsing and search | Search mislabels result types (`servic`, `vulnerabilit`). |
| `backend/app/schemas/scan.py` | `validate_scan_target()`: SSRF and demo allowlist validation | The validator lives on `ScanBase`, so it also runs on the **response** model `ScanRead` (AS-8). |
| `backend/app/scanners/*` | One wrapper per tool; shared `run_subprocess` (argv-only, outcome classification) and `normalize_target` | httpx receives URLs on stdin; Nuclei runs with `-dr` (no redirects) and `-no-interactsh`; Nmap receives hosts as positional argv. |
| `backend/app/tasks/scan_tasks.py` | Celery pipeline subfinder → httpx → nmap → nuclei, with `_check_scope()` re-validation at each handoff; correlation and persistence; hourly `prune_demo_scans` | Re-validates the root target in the worker, so a task injected through Redis still goes through SSRF and demo checks. |
| `backend/app/engines/` | `reasoning.py` (base score + modifiers), `confidence.py`, `correlation.py` (6 rules), `diff.py` (scan comparison) | `diff.py` isn't mentioned in CLAUDE.md. The vulnerability and confidence inputs are mostly never produced (Part D). |
| `backend/alembic/` | 4 migrations including a severity backfill | Runs in `start.sh` and in the demo command. |
| `frontend/` | React 18 + Vite; pages Landing, Dashboard, NewScan, ScanDetail, FindingDetail, Intelligence; editorial CSS | `client.js` sends `VITE_API_KEY` from the build. The self-hosted container runs the **Vite dev server**, not a build. |
| Infra | `docker-compose.yml` (self-hosted); `docker-compose.demo.yml` + `Caddyfile.demo` + `frontend/Dockerfile.demo` + `nginx.demo.conf` (public demo) | The demo overlay puts db, redis, worker and juice-shop on an `internal: true` network, and Caddy is the only publisher. CI asserts this with `scripts/check_demo_compose.py`. |
| CI | `.github/workflows/ci.yml`: backend pytest + coverage, demo-compose isolation check, intelligence validation, ruff (errors only); frontend `npm ci`, `npm audit`, tests, build | No Python or container vulnerability scanning. |

**Unfinished, dead or inconsistent:**
- Vulnerability modifiers and confidence evidence inputs are never produced (CL-2, CL-3).
- `CorrelationResult.combined_risk_level`, `summary`, `amplified_findings` and `mitigated_findings` are computed and then discarded. `routers/findings.py` re-implements the combined-risk rule separately.
- `SECRET_KEY` is unused.
- `ScanStatusUpdate` and `FindingCreate` are exported but unused.
- Both `create_all` and Alembic own the schema.
- `strip_ansi` does not strip standard color codes (CL-5).

### A2. Documentation vs. code

| Document | Claim | Reality (verified) |
|---|---|---|
| README.md:24 | "Hardened by default — API-key auth … no DB/Redis ports exposed" | The DB and Redis claim is true. The API key is compiled into the browser bundle, and api, frontend and juice-shop are bound on `0.0.0.0` (AS-1, DI-1). |
| README.md:149 | "Every endpoint except `/health` requires a valid `X-API-Key`" | `/docs`, `/redoc` and `/openapi.json` returned **200 without a key** on the live stack. `ENVIRONMENT=development` is the default in `config.py`, `.env.example` and the local `.env`. |
| README.md:130, 204 | Modifiers are "sourced from the scanner's raw output"; "Risk scores vary … not a flat default" | Every Nuclei finding gets a flat base score of 1.0. Four vulnerability modifiers can never fire (Part D). |
| README.md:143 | Confidence = scanner reliability + corroborating evidence + library match | Evidence fields are never produced. The library-match bonus is added even when nothing matched. |
| README.md:151 | Scan creation is limited to 5/min "per client" | Self-hosted mode keys the limit by API key (one shared bucket); demo mode keys it by IP. Verified live: the 6th request returned 429. |
| README.md:209–210 | 143 backend / 24 frontend tests | 143 backend passed in this pass. **25** frontend tests pass. |
| CONTRIBUTING.md:38–39 | "125 tests", "21 tests" | Stale: 143 / 25. |
| CLAUDE.md §3 | Architecture listing | Omits `engines/diff.py`, `dependencies/auth.py`, `rate_limit.py`, Alembic, the Landing page and the demo infrastructure. |
| CLAUDE.md §7 | Auth, SSRF, CORS, ports, rate limiting and the sequential pipeline are "actively being hardened" | Those items are implemented, so the section is stale. The real open gaps are the ones in this report. |
| DEMO_DEPLOYMENT.md | Demo isolation description | Matches the overlay, the CI checker and the code. Its claim that "only Caddy publishes ports" holds. |
| notes.md (2026-11-21) | npm audit 0 advisories; 143 backend tests | Both re-verified. |

---

## Part B–D — Findings

Format: `ID [SEVERITY] path:line — description — how confirmed — suggested fix`

### 1. Application Security

**AS-1 [HIGH] `frontend/src/api/client.js:8`, `scripts/setup.sh` (copies `API_KEY` into `VITE_API_KEY`), `docker-compose.yml:74-75` — The private API key is shipped to every browser.**
- **Description:** In self-hosted mode the only credential is the shared `API_KEY`, and setup copies it into `VITE_API_KEY`. Vite inlines `import.meta.env.VITE_API_KEY` into the served JavaScript. The frontend is published on `0.0.0.0:5173`. Anyone who can load the page can read the key and get full API control: launch scans against any public target from the operator's IP, read all findings, and delete scans.
- **How confirmed:** Ran `vite build` with `VITE_API_KEY=AUDIT_CANARY_7f3a`; the canary appears verbatim in `dist/assets/index-*.js`. Port bindings were read from Compose. The demo mode does the same thing on purpose with a public key, which is fine there.
- **Fix:**
  - Bind published ports to `127.0.0.1`.
  - Stop treating the build-time key as a secret: put the API behind a reverse proxy that injects the header server-side, or add a login that issues an httpOnly session cookie.
  - Say plainly in the README that anyone who can load the UI holds the key.
- **Status (2026-12-06, AS-1/DI-1 pass): fixed** on this branch.
  - **Self-hosted (production build, 2026-12-07).** The browser calls same-origin `/api/v1` and never holds the key. The default frontend container is no longer the Vite dev server: `frontend/Dockerfile` builds static files in a Node stage and serves them from unprivileged nginx (uid 101, port 8080, read-only filesystem, all capabilities dropped, base pinned by digest). nginx proxies `/api/` and sets `X-API-Key` with `proxy_set_header` from the container's runtime `API_KEY`, rendered into `/etc/nginx/conf.d` at start by the image's envsubst step, so the key is in no built file and no image layer, and a key sent by the browser is overwritten. The container refuses to start when `API_KEY` is unset, empty or contains characters unsafe in a config (`05-require-api-key.sh`), and a second guard fails startup if the rendered config lacks the header (`25-verify-rendered-config.sh`): the upstream envsubst step only logs an error when `conf.d` is unwritable and nginx then starts with no server block. Proxy limits: 64k request bodies, 5 s connect and 60 s send/read timeouts. `VITE_API_KEY`, `VITE_API_URL`, `frontend/.env.example` and setup's `frontend/.env` were removed, `vite.config.js` still refuses to start or build while `VITE_API_KEY` is set, and it and its dev proxy now serve only the separate `docker-compose.dev.yml` overlay (`frontend/Dockerfile.dev`). Nothing in `frontend/src` reads a `VITE_*` value other than `VITE_DEMO_MODE`.
  - **Demo.** Demo mode now requires no key (`dependencies/auth.py`). A key on a public site is public anyway; the bounds are the Juice-Shop-only allowlist, per-IP rate limit, daily ceiling and 24 h pruning. `DEMO_API_KEY` and the demo build argument were removed. `scripts/check_demo_compose.py` (run in CI) now fails if the demo frontend gets any `*KEY*` build argument or `API_KEY` in its environment.
  - **Residual, accepted.** There are no user accounts, so whoever can reach the frontend port can use the app; the proxy adds the key for them. The port is bound to `127.0.0.1` (DI-1). `docker-compose.override.yml.example` and `Caddyfile.example` warn about this, and the Caddy example requires `basic_auth`. The README tells existing self-hosters to rotate `API_KEY` and delete `frontend/.env`. The local `.env` key on the audit machine was rotated.
  - **How verified (re-run 2026-12-07 on the production images, `scripts/check_frontend_image.py`, also run in CI):**
    - Every layer and the image config of the self-hosted and demo frontend images were searched for the real key from `.env` (identified by sha256 prefix, never printed) and a random canary key: 0 hits. The scan was shown to find strings (`proxy_set_header` 7, `API_KEY` 6 hits in the same image, a nonsense string 0).
    - The files nginx serves, taken from the running self-hosted container, were searched for the key values, `VITE_API_KEY`, `API_KEY` and `X-API-Key`: 0 hits. In the demo image, 0 hits for all of them in every layer.
    - Against an echo upstream, the proxied request carried the container's key (sha256 compared) both when the browser sent a different `X-API-Key` and when it sent none; the browser's own value never arrived.
    - The container exits non-zero with an error when the key is unset, empty, or contains `;`, a quote, a space or `$`, and when `conf.d` is unwritable.
    - In Chrome on the production build (self-hosted and demo), every request, including the Rescan `POST`, went to same-origin `/api/v1/...` with only `Accept` and `Content-Type` headers; no 64-hex string appears in any page text.
    - Earlier checks of the dev server and the old `dist/` trees still hold for the dev overlay.

**AS-2 [MEDIUM] `backend/app/scanners/utils.py:22-36` — The SSRF denylist misses non-global ranges, notably `100.64.0.0/10`.**
- **Description:** `is_internal_ip` uses `is_private`/`is_link_local`/…, and Python does **not** count shared address space `100.64.0.0/10` as private. That range includes Alibaba Cloud's metadata service `100.100.100.200`, carrier-grade NAT (CGNAT) and Tailscale addresses.
- **How confirmed:** Ran `is_internal_ip` over test IPs: `100.100.100.200` and `100.64.0.1` → allowed. Live: `POST /api/v1/scans/ {"target":"100.100.100.200"}` was **accepted and dispatched**; I stopped the worker and deleted that scan. Loopback, `169.254.169.254`, RFC 1918, `::1`, `::ffff:127.0.0.1`, `fd00:ec2::254` and the decimal form `2130706433` were all correctly rejected with 422.
- **Fix:** Reject anything where `not ip.is_global`, and handle `ipv4_mapped` and 6to4 explicitly.
- **Status (2026-12-06, fourth pass): fixed**, together with the subdomain check under AS-3.
  - **What changed.** `scanners/utils.py` holds one explicit list of blocked networks (`_BLOCKED_NETWORKS`) and `blocked_address()`, which every target goes through. IPv4: `0.0.0.0/8`, RFC 1918, `100.64.0.0/10` (CGNAT, Alibaba's `100.100.100.200`), `127/8`, `169.254.0.0/16`, `192.0.0.0/24` (Oracle's `192.0.0.192`), documentation and benchmark ranges, multicast and reserved space. IPv6: `::/8` (so `::`, `::1` and every IPv4-mapped form, refused wholesale), NAT64, 6to4 and Teredo prefixes, `fc00::/7` (AWS `fd00:ec2::254`), `fe80::/10`, `fec0::/10` and `ff00::/8`. The list is explicit because `ipaddress.is_global` differs between Python patch releases; `not is_global` is applied as well.
  - **Spellings.** `127.1`, `0x7f.1`, `0177.0.0.1` and `2130706433` are refused as ambiguous before any lookup (a final label that is all digits or `0x...` must be a canonical dotted quad), as are non-ASCII hostnames (the idna codec folds full-width digits into ASCII ones). Bare IPv6 literals such as `::1` used to normalize to an empty target and were refused by accident; `normalize_target` now keeps them.
  - **Hostnames.** Every A and AAAA record (`getaddrinfo`, system resolver) must be public; one blocked record rejects the name. An unresolvable name is refused with its own reason.
  - **Behaviour confirmed before the change.** The old `is_internal_ip` allowed `100.64.0.1`, `100.100.100.200`, `100.127.255.255`, `192.0.0.192` and `2002:7f00:1::` (6to4 for 127.0.0.1) and blocked the rest of a 23-address sample.
  - **How verified.** `tests/test_target_validation.py` (113 tests): 28 IPv4 and 22 IPv6 blocked literals (the IPv6 ones bare and bracketed), 21 numeric spellings, non-ASCII names, public literals accepted, 10 hostnames resolving to one blocked address, 5 mixed good-and-blocked record sets (resolver mocked), and the `ScanCreate` schema. IP literals are tested with the resolver set to fail the test if it is called. With the blocklist reduced to the old Python flags, 15 of them fail, including every CGNAT and 192.0.0.0/24 case. No scan was run and the live API was not called.

**AS-3 [MEDIUM] `backend/app/schemas/scan.py:47-51`, `backend/app/tasks/scan_tasks.py:52-69` — DNS rebinding between validation and scanning (self-hosted mode).**
- **Description:** Targets are resolved and checked, and then each tool (httpx, nmap, nuclei) resolves the name again on its own. A target that returns a public IP at check time and `169.254.169.254` or `10.x` at scan time gets scanned internally. Demo mode is not affected: its worker has no route out and only `juice-shop` is allowed.
- **How confirmed:** Read the code. The repository's own `ponytail:` comment acknowledges it, and no IP pinning exists anywhere.
- **Fix:** Resolve once, pass pinned IPs to the tools (for example httpx/nuclei `-resolvers` or a host override, nmap by IP), or give the worker an egress firewall that blocks non-global destinations.
- **Status (2026-12-06, fourth pass): partly fixed.** Re-checking at scan time was already in place (`_check_scope` called `validate_scan_target`, which resolves, at each handoff); what was missing was a record of it and the address ranges above.
  - **Subdomains.** `scan_tasks._screen()` resolves every discovered name again, with fresh DNS, before httpx, again after httpx (a name that rebinds while httpx runs loses its results), before nmap and before nuclei. A name is dropped if it is outside the target's name space, does not resolve, or has any record in a blocked range. The stage about to run records `"dropped": {"count": n, "reasons": {"blocked_address": n, "unresolvable": n, "out_of_scope": n}}` in `stage_status`; the key is absent when nothing was dropped, so existing stage records are unchanged. The Subdomain findings subfinder reported stay, with their `resolves_to_internal_ip` flag (passive data; only the active scanners are held back).
  - **Demo allowlist.** Same gap in principle, none in practice. Demo mode accepts the name `juice-shop` and nothing else, and never resolves it (the bundled target is meant to be internal), so a repointed `juice-shop` name would not be caught by address. It cannot be reached through a subdomain, because `_in_scope_name` requires an exact match for that root. The demo worker has no outbound route. The `DEMO_MODE` branch in `_scope_reason` still resolves and screens any other demo target, should one ever be added. **Accepted risk (2026-12-07):** the allowlist stays as the name `juice-shop`. Reasons: the demo worker is attached only to the `internal: true` network and has no outbound route, and the name resolves only through Docker's embedded DNS to the bundled container, so there is nothing to repoint it at.
  - **Still open.** Each scanner resolves the name once more itself after the last check, so a rebind inside that window is not caught. Closing it needs IP pinning or a worker egress firewall; the `ponytail:` comment in `validate_scan_target` says so.
  - **How verified.** `tests/test_target_validation.py`: a pipeline run with the four scanners mocked and a resolver giving 169.254.169.254, a CGNAT address, a mixed record set, NXDOMAIN and an out-of-scope name. None reaches httpx, nmap or nuclei, and the drop counts and reasons are exact. A host that is public when queued and flips to 169.254.169.254 while httpx runs is gone before nmap and nuclei and counted. `_screen` called twice around a DNS change drops on the second call, so nothing is cached. A root that now resolves internal fails the scan. A clean run records no `dropped` key. No scan was run.

**AS-4 [MEDIUM] `frontend/src/pages/FindingDetail.jsx:137`, `ScanDetail.jsx:447`, `Intelligence.jsx:132`; `argus-intelligence/schema.json:44-46` — Possible stored XSS via intelligence `learning_resources` links.**
- **Description:** Library URLs are rendered as `<a href={res}>`. React 18.3.1 (the locked version) only warns on `javascript:` URLs; it does not block them. The schema's `"format": "uri"` is not actually enforced: `jsonschema.FormatChecker()` has no `uri` checker unless `rfc3987` is installed, and it isn't. A merged library contribution with `javascript:…` would therefore run script, on click, in the origin that holds the API key.
- **How confirmed:** Ran the project's validator configuration on `["javascript:alert(document.domain)"]` and on `["not a url"]`. Both produced **no errors**.
- **Fix:** Add a schema `pattern` of `^https?://`, and add a render-time check that only allows the `http:` and `https:` schemes.
- **Status (2026-12-06, fourth pass): fixed.**
  - **Did any entry violate it?** No. All 48 `learning_resources` links in the 45 entries are `http://` or `https://`.
  - **Schema.** `learning_resources` items now need `pattern: ^https?://[^\\s/?#][^\\s]*$`; the unenforced `format: uri` is gone.
  - **Validator.** `scripts/validate_intelligence.py` also checks every link explicitly (`check_link_schemes`): scheme must be http or https, a host must be present, no whitespace or control characters. The error names the scheme.
  - **Frontend.** A new `SafeLink` component, used by `FindingDetail`, `ScanDetail` and `Intelligence`, links only URLs that `new URL()` parses as http or https, uses the normalized URL, and adds `target="_blank" rel="noopener noreferrer"`. Anything else (javascript:, data:, file:, relative, unparsable) is shown as plain text, so it also protects links already stored in old findings.
  - **How verified.** `test_intelligence_schema.py`: 18 bad links (javascript: in two cases, data:, file:, vbscript:, ftp:, mailto:, protocol-relative, relative, no host, leading space, trailing newline, upper-case scheme, ...) each fail the validator, the schema pattern alone rejects javascript:, data:, file: and ftp:, and good links pass. `SafeLink.test.jsx` (13 tests) and `Intelligence.links.test.jsx` (renders the real page with a javascript:, data: and file: entry: one anchor, with the right `rel`, the rest inert text). Frontend 41 tests pass (was 27) and `vite build` succeeds. The validator passes on all 45 real entries.

**AS-5 [MEDIUM] `backend/app/main.py:33-40`, `backend/app/config.py:7` — API docs and the OpenAPI schema are unauthenticated outside `ENVIRONMENT=production`.**
- **Description:** The default value and the `setup.sh`/`.env.example` value are both `development`, so `/docs`, `/redoc` and `/openapi.json` are public on `0.0.0.0:8000` and list all 19 operations.
- **How confirmed:** Live: `/docs` → 200 and `/openapi.json` → 200 with no key. Demo mode sets `production` and is not affected.
- **Fix:** Default to docs off, or mount the docs behind `verify_api_key`.
- **Status (2026-12-06, fourth pass): fixed.** `/docs`, `/redoc` and `/openapi.json` are served only when `API_DOCS_ENABLED` is `1`, `true`, `yes` or `on` (any case). Unset, empty, a typo (`tru`, `enabled`) or anything else means off, and `ENVIRONMENT` no longer plays a part. In demo mode they are off whatever the variable says (`Settings.api_docs_enabled`). The variable is a string on purpose: a boolean field would stop the API starting on a typo. It is documented in `.env.example` and the README.
  - **How verified.** `tests/test_api_docs.py` (20 tests) boots the real app in a fresh interpreter for three cases and requests all three URLs: default (404, 404, 404), `API_DOCS_ENABLED=true` (200, 200, 200), and demo mode with the variable set to `true` (404, 404, 404, `/health` still 200). A typo value is covered through the settings property instead (booting the app costs about 10 s each): 10 off-values and 6 on-values, each with and without demo mode.

**AS-6 [MEDIUM] `backend/app/config.py:6-8,18`, `.env.example` — Placeholder credentials are accepted at runtime.**
- **Description:** If `.env` is missing or copied by hand (DEMO_DEPLOYMENT.md step 1 tells operators to copy `.env.example`), the API accepts `change-me-in-production` or the published placeholder `generate-a-long-random-value-here` as a valid key. Nothing checks this at startup.
- **How confirmed:** Read the code. Setting values are used directly, with no validator.
- **Fix:** Refuse to start when `active_api_key` is a known placeholder or shorter than 32 characters.

**AS-7 [MEDIUM] `backend/app/scanners/nmap.py:76-79`, `backend/app/scanners/utils.py:11-19` — Nmap receives hostnames as positional argv with no `--` terminator and no hostname-syntax validation.**
- **Description:** A scan-derived subdomain such as `--script=http-title.example.com` survives `normalize_target`, passes the in-scope suffix check, and reaches nmap as an **option**. The only current barrier is that glibc's `getaddrinfo` refuses names beginning with `-`, which happens to make `_check_scope` reject them. That is accidental protection, not a design guarantee.
- **How confirmed:**
  - With a resolver that answers wildcard DNS, `_check_scope` returned `True`, and nmap's argv contained `'--script=http-title.example.com'` (mocked subprocess).
  - Inside the real Linux worker, dnspython resolved `-abc.8.8.8.8.nip.io` → `8.8.8.8`, but `socket.getaddrinfo` refused it.
  - So the path is open in code and currently blocked by libc behaviour. subfinder (`-d`), nuclei (`-u`) and httpx (stdin) are not affected.
- **Fix:** Validate RFC 1123 hostname or IP syntax in `normalize_target`/`validate_scan_target`, and put `--` before the target list in the nmap argv.

**AS-8 [MEDIUM] `backend/app/schemas/scan.py:75,89` — The SSRF validator also runs on reads, which makes old scans return 500.**
- **Description:** `ScanRead` inherits `ScanBase`'s target validator, so every `GET /scans/{id}` (and every `POST` that returns an existing scan) performs a live DNS lookup from the API. When a scanned domain expires or starts resolving to a private IP, its scan can no longer be fetched (500).
- **How confirmed:** `ScanRead.model_validate(...)` with target `expired-domain.invalid` raised `ValidationError: Could not resolve target hostname`.
- **Fix:** Move the validator to `ScanCreate` only.
- **Status (2026-12-06, fourth pass): fixed**, and the cause was wider than the finding said.
  - **Reproduced first.** `ScanRead.model_validate` raised for targets `expired-domain.invalid` and `localhost`, as reported.
  - **Cause 1: the target check on reads.** `ScanRead` inherited the validator from `ScanBase`, so every read did a live DNS lookup and applied today's rules to a stored value. Moved to `ScanCreate` only.
  - **Cause 2, found while testing: NULL `correlation_modifier`.** The column is nullable with no server default and `FindingRead` declared a plain `float`, so any finding stored with NULL there failed validation (500) on every endpoint that returns findings, including the diff. `FindingBase` now reads NULL as 0.0.
  - **Not a cause:** rows rewritten by `strip_scanner_content.py`. With every other column current, stripped Nuclei and nmap `raw_data` reads and diffs normally. Missing `stage_status` keys do not break reads either (`{}` and partial dicts both read; the stage bar renders only the keys it finds).
  - **How verified.** `tests/test_old_scans.py` (7 tests, real Postgres): scans whose targets are unresolvable, `localhost`, `100.100.100.200` and `169.254.169.254` read through the scan, status, findings, summary and history endpoints; a read never looks up the scan's target in DNS; an old-shaped record (NULL optional columns, NULL and `{}` `raw_data`, a stage_status with one key, a pre-`stage_status` `{}`); and a stripped record (vulnerability and port `raw_data` produced by `stored_raw_data()`) that reads and diffs. With the old `ScanRead` restored, 7 fail; with only the `correlation_modifier` fix removed, 6 fail.

**AS-9 [MEDIUM] `backend/app/main.py` (no header middleware), `frontend/nginx.demo.conf`, `Caddyfile.demo` — No security headers anywhere.**
- **Description:** The API, the demo nginx and Caddy set no CSP, `X-Content-Type-Options`, `X-Frame-Options`/`frame-ancestors`, `Referrer-Policy` or HSTS. The UI also loads Google Fonts from a third party, which matters for a future CSP and for privacy.
- **How confirmed:** Live API response headers were only `server: uvicorn`, `content-type`, `content-length` and `vary`. Configs were read in full.
- **Fix:** Add a `header` block in Caddy (HSTS, CSP `default-src 'self'`, `nosniff`, `frame-ancestors 'none'`, a Referrer-Policy) and self-host the fonts.

**AS-10 [LOW] `backend/app/routers/*` — Rate limiting covers only `POST /scans/`.**
- **Description:** Every GET (dashboard aggregates, 500-row pages, full library dumps) is unlimited, and in demo mode those are public. Failed authentication is not throttled either; with 256-bit keys, brute force is not practical.
- **How confirmed:** Live: requests 1–5 → 200 and request 6 → 429; seven requests with wrong keys returned 401 every time.
- **Fix:** Add a default limit for every route (`default_limits`) and a Caddy-level limit in front of the demo.

**AS-11 [LOW] `backend/app/database.py:6` — `echo=True` logs every SQL statement and its bound parameters (targets, IDs) at INFO.**
- **How confirmed:** 78 statement log lines in the API container during a few minutes of use.
- **Fix:** Turn echo off, or make it configurable.

**AS-12 [LOW] `backend/app/main.py:104-137` — `/health` is unauthenticated and reports DB and Redis connectivity plus library counts.** In demo mode Caddy routes it publicly.
- **How confirmed:** Live response.
- **Fix:** Return only `{"status":"ok"}` publicly and keep the detail behind auth.

**AS-13 [LOW] `backend/app/routers/scans.py:228-235` and similar handlers — Malformed UUID path parameters return 500 instead of 422.**
- **How confirmed:** `GET /api/v1/scans/not-a-uuid` → `500 internal_error`.
- **Fix:** Type the path parameters as `uuid.UUID`.

**AS-14 [LOW] `backend/app/schemas/scan.py:71` — `audience` is an unvalidated free-form string that is stored and passed to the worker.**
- **How confirmed:** Read the code.
- **Fix:** Restrict it to a `Literal[...]` of the five personas.

**AS-15 [LOW] `backend/app/scanners/nmap.py:91` — Nmap XML is parsed with stdlib `xml.etree` (Bandit B314).** The input is produced locally by nmap, so risk is low.
- **How confirmed:** Bandit run.
- **Fix:** Use `defusedxml`.

### 2. Supply Chain

**SC-1 [HIGH] `backend/Dockerfile:9-26` — Outdated scanner binaries that parse hostile input.**
- **Description:** subfinder 2.6.6 (Go 1.21.8), httpx 1.6.5 (Go 1.21.11) and nuclei 3.3.9 (Go 1.22.2) all process attacker-controlled HTTP, TLS, HTML and DNS from scan targets. Trivy reports, per binary:
  - **httpx:** 53 HIGH/CRITICAL, including CRITICAL **CVE-2025-68121** (Go `crypto/tls` certificate validation on session resumption), and `golang.org/x/net/html` CVE-2026-25681 and CVE-2026-27136 (the HTML parser used on target responses).
  - **nuclei:** 73, including CRITICAL **CVE-2024-24790** (Go `net/netip` handling of IPv4-mapped IPv6), CVE-2025-68121, **GHSA-r277-6w6q-xmqw** (kin-openapi) and CVE-2026-118264 (echo).
  - **subfinder:** 57, including CVE-2024-24790, CVE-2025-68121 and CVE-2023-45288 (HTTP/2 CONTINUATION frames).

  Exploitability of each individual CVE in these tools' code paths was **not** verified, and many are denial of service. The scanners run as root (DI-2).
- **How confirmed:** Trivy (`aquasec/trivy:latest`, vuln DB as of 2026-12-06) against the freshly built `argus-audit-api` image.
- **Fix:** Upgrade to current releases, verify checksums (next finding), and add a Trivy image scan to CI with a severity gate.
- **Follow-up tied to this upgrade:** Nuclei host skipping is currently disabled (`-nmhe`) because v3.3.9 treats different ports of one host as one target (see "Nuclei v3.3.9 host-error skipping misbehaves" in the Correction section). After upgrading, re-test that behavior and decide whether to bring back a per-host error cap.
- **Status (2026-12-06, SC-1 pass): fixed** on this branch, with residuals below.
  - **Versions, before → after:**

    | Component | Before | After |
    |---|---|---|
    | subfinder | 2.6.6 | 2.17.0 |
    | httpx | 1.6.5 | 1.13.0 |
    | nuclei | 3.3.9 | 3.11.1 |
    | nmap | 7.95 (Debian package) | 7.993 (built from the upstream source release) |
    | nuclei-templates | 10.5.4, unpinned and stored in a named volume | 10.5.4, pinned and baked into the image |

    Each is the latest stable release on 2026-12-06. Every download is checked against its published SHA-256 (SC-2).
  - **Nuclei's default exclusions.** As a non-root user, Nuclei reads `.nuclei-ignore` (default-skipped tags `dos`, `fuzz`, `bruteforce`, `local` and `txt-service`, plus weak-matcher files) from `~/.config/nuclei`, which only the old root `-update-templates` step had filled. Without it, 10 more templates load (open-proxy, fuzzing, backup-file). The image now installs the file from the pinned templates.
  - **Least privilege:**
    - api and worker run as uid 10001 (`argus`) with `cap_drop: [ALL]`. The API also has `no-new-privileges`.
    - The worker adds back only `NET_RAW`, matching nmap's `cap_net_raw+eip` file capability, and `NMAP_PRIVILEGED=1` is set.
    - `NET_ADMIN` was tested and is not needed. `no-new-privileges` is not set on the worker: with it, nmap fails with "Couldn't open a raw socket".
    - Without `NMAP_PRIVILEGED`, nmap silently falls back to a connect scan. Without `NET_RAW`, the kernel refuses to run nmap, which `run_subprocess` now reports as a failed stage instead of raising.
  - **How verified:**
    - **nmap, under the production restrictions** (`CapBnd 0x2000`): it printed `Initiating SYN Stealth Scan` against Juice Shop and scanme.nmap.org. The open ports match the pre-upgrade root baseline exactly: Juice Shop 3000; scanme 22, 80, 9929 and 31337, with identical OpenSSH and Apache versions.
    - **Nuclei exclusions:** all 16 `-etags` tags still exist (3–1,470 templates each), and all 6 excluded IDs exist under the same names. The app's argv now loads 3,183 templates (old engine: 3,190). The only templates new to this engine were 2 `headless/` tech detections, which never run without `-headless`. The request dump on the new engine found 9 more traversal templates (see the correction under AS-16), now excluded by ID. The final dump has no SQLi, `<script>`, command-injection, traversal-exploit or cloud-metadata payloads, and the 15 excluded IDs sent 0 requests.
    - **Real scans:** four API scans of Juice Shop (three on the first build, one on the final image) each completed in about 2:15 with 15 findings and the same 13 Nuclei matches as before the upgrade, from the same 6 templates. Only the URL `swagger-api` matched first (`swagger.json` or `swagger.yaml`) varied between runs. The demo overlay also ran a full scan (13 matches) as the non-root user without the source bind mount.
  - **Trivy** (`aquasec/trivy` 0.77.0, DB 2026-12-06 07:04 UTC), worker image, before → after:

    | Severity | Before | After |
    |---|---|---|
    | CRITICAL | 8 | 0 |
    | HIGH | 263 | 104 |
    | MEDIUM | 426 | 116 |
    | LOW | 311 | 77 |
    | UNKNOWN | 32 | 14 |
    | **Total** | **1,040** | **311** |

    httpx is now clean.
  - **Residual HIGH (104):**
    - **47 in Debian packages** (util-linux family, sqlite). No fixed version is published yet. The image applies Debian's security updates at build time, which removed the 7 fixable ones (OpenSSL, zstd).
    - **28 in nuclei and 29 in subfinder.** Go stdlib and module CVEs that have fixes in newer Go and module versions, but these are already the latest upstream releases. Fixing them means rebuilding the tools from source with a newer Go toolchain, which would replace the checksum-verified official binaries. Not done; wait for upstream releases.
    - **Python:** 0 (the 2 HIGH vendored in setuptools were fixed by upgrading it).
    - **Trivy gate added (2026-12-06):** a CI job (`images`) builds the backend image (run by both api and worker), the self-hosted frontend image and the demo frontend image. It scans them with Trivy 0.77.0, pinned by digest, on every push, every pull request and weekly. It fails on any CRITICAL and writes HIGH and below to the job summary.
      - The first local run found 2 CRITICAL in the self-hosted frontend image, both in the npm that ships with `node:20-alpine` (npm 10.8.2's bundled `tar` and `cross-spawn`). `frontend/Dockerfile` now installs npm 11.21.3, the newest that supports Node 20, which removes both.
      - Gate counts (CRITICAL/HIGH): api+worker 0/104, frontend 0/34, frontend-demo 0/13.
      - Node 20 itself reached end of life in April 2026. **Moved (2026-12-06, second pass):** both frontend images and CI now use Node 26 "Lithium". It has been Active LTS since 2026-10-28, per the nodejs/Release schedule, and nodejs.org lists 26.14.0 as LTS.
        - The base images are pinned by digest: `node:26-alpine@sha256:454d0b04…` and the demo's `nginx:alpine@sha256:7fc0fb4a…`.
        - Node 26 bundles npm 11.21.3, so the separate npm upgrade is gone.
        - Trivy, CRITICAL/HIGH: api+worker 0/104, frontend 0/20 (was 0/34), frontend-demo 0/13.

**SC-2 [MEDIUM] `backend/Dockerfile:9-30` — Binaries and templates are downloaded without integrity checks.**
- **Description:** The binaries are fetched over HTTPS with `wget` but no checksum or signature verification. Nuclei templates are fetched unpinned at build time with `|| true`, so a failed download produces an image with no templates while the build still "succeeds".
- **How confirmed:** Read the Dockerfile.
- **Fix:** Pin a SHA-256 for each zip (ProjectDiscovery publishes `*_checksums.txt`), pin the templates to a release tag, and fail the build when they are missing.
- **Status (2026-12-06, SC-1 pass): fixed.**
  - `backend/Dockerfile` pins each version with its SHA-256 and runs `sha256sum -c`, which fails the build on a mismatch. The hashes come from the releases' `*_checksums.txt` files (and `nmap.org/dist/sigs` for nmap).
  - The templates tarball is pinned to `v10.5.4` with the hash from `nuclei-templates-10.5.4_checksums.txt`. Its extraction fails the build if missing (no `|| true`).
  - All five checks printed `OK` during the build.
  - The templates now live in the image, not a named volume; a volume would keep serving an old copy after an image upgrade.

**SC-3 [MEDIUM] `backend/requirements.txt:1-15` — Python dependencies are unpinned.**
- **Description:** 13 of 15 dependencies are unpinned, with no lockfile or hashes. Every build pulls whatever is newest. The pip-audit result below is valid only for the set resolved on 2026-12-06 (fastapi 0.165.2, starlette 1.10.0, SQLAlchemy 2.1.10, celery 5.7.0, …). Test-only packages (`pytest`, `httpx2`) are installed into the production image.
- **How confirmed:** Read the file, and captured `pip freeze` from the built image.
- **Fix:**
  - Generate a hashed lockfile with `pip-compile --generate-hashes` or `uv lock`.
  - Split runtime and dev requirements.
  - Add `pip-audit` to CI.

**SC-4 [MEDIUM] Base image `python:3.11-slim` (Debian 13.8) — 85 HIGH + 1 CRITICAL OS-package findings.**
- **Description:**
  - The CRITICAL is `openssh-client` CVE-2026-60002, with no fix available yet.
  - Fixes are available but not applied for `openssl`/`libssl3t64` CVE-2026-107494 and CVE-2026-124709 (→ 3.5.10-1~deb13u1) and `libzstd1` CVE-2026-124851, because a cached apt layer was reused.
  - The runtime image also carries `git`, `curl`, `wget`, `unzip` and `openssh-client`, which it doesn't need at runtime.
  - Trivy also flags base-image Python tooling: `wheel` 0.45.1 CVE-2026-24049 and `jaraco.context` 5.3.0 CVE-2026-23949.
- **How confirmed:** Trivy, same run.
- **Fix:**
  - Use a multi-stage build that downloads in a builder stage and copies only the binaries.
  - Run `apt-get upgrade`, or rebuild with `--pull --no-cache` on a schedule.
  - Pin the base image by digest.

**SC-5 [LOW] `backend/requirements.txt:15` — `pytest==8.2.1` has CVE-2025-71176 (PYSEC-2026-1845 / GHSA-6w46-j5rx-g56g).**
- **Description:** The fix is in 9.0.3. The issue is predictable `/tmp/pytest-of-{user}` directories, which allows a local denial of service or privilege escalation. Because test dependencies ship in the production image, it is present in the deployed container.
- **How confirmed:** `pip-audit` against both `requirements.txt` and the exact `pip freeze` of the built image. This was the only Python finding.
- **Fix:** Upgrade to 9.0.3 or later and move it to dev requirements.

**SC-6 [LOW] `.github/workflows/ci.yml:12-13,52-53` — Actions are referenced by mutable tags (`@v7`), not commit SHAs.**
- **Description:** Repo settings allow all actions and do not require SHA pinning. CI has no Python or container vulnerability gate (only `npm audit`).
- **How confirmed:** Read the workflow; `GET repos/.../actions/permissions`.
- **Fix:** Pin actions by SHA and add `pip-audit` and Trivy jobs.

**SC-7 [LOW] `frontend/Dockerfile:4` — The self-hosted frontend image uses `npm install` instead of `npm ci`,** so the lockfile is not enforced there. The demo Dockerfile and CI correctly use `npm ci`.
- **How confirmed:** Read the Dockerfile.

### 3. Docker / Infrastructure

**DI-1 [HIGH] `docker-compose.yml:26-27, 33-34, 74-75` — Self-hosted mode publishes juice-shop (3000), api (8000) and the Vite dev server (5173) on all host interfaces.**
- **Description:** Juice Shop is deliberately vulnerable, so anyone on the same network can attack it. On Linux, Docker-published ports bypass ufw/firewalld. Combined with AS-1 (the key is in the bundle), any network-adjacent person controls the scanner.
- **How confirmed:** Read the Compose file. The README documents these ports without mentioning that they are bound to every interface.
- **Fix:** Use `127.0.0.1:` for every published port (the README already says the tool is local-first). Never publish Juice Shop.
- **Status (2026-12-06, AS-1/DI-1 pass): fixed** on this branch.
  - **What changed.** The API is published on `127.0.0.1:8000` and the frontend (container port 8080) on `127.0.0.1:5173`. Juice Shop, Postgres and Redis are not published: nothing on the host needs them, since the worker reaches Juice Shop on the Compose network. `docker-compose.override.yml.example` documents opt-in LAN and reverse-proxy exposure, with a warning that the frontend port grants full use of the app.
  - **How verified** (the default stack brought up on its real default ports):
    - **Re-check on the production frontend (2026-12-07):** the stack was run on renumbered loopback ports because another project holds 5173 on this machine (frontend `127.0.0.1:15173`, API `127.0.0.1:18000`, same bind). `Get-NetTCPConnection -State Listen` with owning process: every Docker-owned listener is `127.0.0.1` (this stack, other projects' 5173, 5678, 18080, 18443); none is on `0.0.0.0` or `::`. `docker ps` shows no published port for Postgres, Redis, Juice Shop or the worker, and the frontend answers on its loopback port.
    - **Host listening sockets** (`Get-NetTCPConnection -State Listen`, 65 sockets with owning process): Docker owns only loopback listeners (`127.0.0.1` on 5173 and 8000, plus other projects' 5678, 18080 and 18443). Nothing Docker-owned listens on `0.0.0.0` or `::`. The remaining wildcard listeners belong to Windows services and other host software, not Docker.
    - **Inside the Docker VM:** `netstat` shows only `127.0.0.1:8000` and `127.0.0.1:5173`; nothing on 3000, 5432 or 6379.
    - **From the host's LAN IP:** 5173, 8000, 3000, 5432 and 6379 all refused.
    - **From loopback:** the frontend `200`; `/health` `200` with database and Redis connected; the API `401` without a key and `200` through the frontend proxy.
    - The browser run under AS-1 used this stack.

**Product-name matching for nmap (2026-12-06, second pass), not part of an original finding.**
- Services can now match on nmap `-sV`'s product string, through a new `nmap_product_names` field. Matching is exact after normalizing case and spacing. The validator requires each name to be a fixed `p/.../` field of `nmap-service-probes` in the worker image, and a test shows a made-up product name fails.
- **Not used yet, by evidence.** Real scans by Argus's own nmap stage (nmap 7.993) found:
  - MinIO RELEASE.2026-11-23 on ports 9000 and 9001: "Golang net/http server". nmap's MinIO signatures expect `Server: MinIO` to be followed directly by `Vary: Origin`, and current MinIO sends `Strict-Transport-Security` between them.
  - Elasticsearch 8.17.0 on 9200 and 9300: unidentified (`wap-wsp?`, `vrace?`). nmap stops after its GenericLines probe and never sends the GET its "Elasticsearch REST API" signature would match.

  So MinIO stays removed and Elasticsearch gets no product names. The existing `elasticsearch` service name also did not come back for 8.17.

**MinIO and Elasticsearch outcomes (2026-12-06, third pass).** Each was run through Argus's own httpx, nmap and Nuclei stages and the processor (`.scratch/sc1/stack_probe.py`).
- **MinIO is back** as `technologies/minio_console`, guidance about an exposed management console. It matches httpx's `webserver` or page `title` exactly after normalizing case and spacing; `processor.py` now tries the Server header, then the title, against the technology's file name or `service`.
  - Proof: MinIO RELEASE.2026-11-23 with the console on 8080 gave httpx `webserver: MinIO Console` and `title: MinIO Console`, matched to `technologies/minio_console`.
  - **Limit:** on MinIO's default console port, 9001, nothing reaches it. httpx probes only 80, 443, 3000, 8000, 8080 and 8888, and nmap reports 9001 as "Golang net/http server". Adding 9001 to httpx's ports is a decision for the owner.
- **Elasticsearch is removed.**
  - No loaded Nuclei template identifies it by its own ID. The one that does, `elasticsearch`, is excluded because it reads `_all/_search`. On 8.17.0, with security off and on, only generic fingerprinters fired, and only when Nuclei was pointed at `:9200` by hand: `fingerprinthub-web-fingerprints` (matcher `elasticsearch`) and `favicon-detect` (`elastic-database`). Matching on their template IDs would match every product they fingerprint.
  - 7.17.29, the latest 7.x, did no better: nmap reports `wap-wsp` with no product (its "Elasticsearch REST API" signatures expect `HTTP/1.0`; Elasticsearch answers `HTTP/1.1`), with the same generic Nuclei matches.
  - The library is still 45 entries: 23 services, 13 technologies, 9 vulnerabilities.

**DI-2 [MEDIUM] `backend/Dockerfile` (no `USER`), `docker-compose.yml:36-39, 57-60` — Every container runs as root, and the worker has a writable bind mount of the source tree.**
- **Description:** The API and worker run as uid 0. In self-hosted mode the worker mounts `./backend:/app` read-write while running nmap and nuclei against hostile targets as root. A scanner exploit could therefore modify host source code. No `cap_drop`, `read_only` or `no-new-privileges` is set.
- **How confirmed:** `docker compose exec api id` → `uid=0(root)`; read the Compose file.
- **Fix:** Add a non-root `USER` (nmap `-sV` works without root), mount `:ro`, and add `cap_drop: [ALL]` plus `security_opt: [no-new-privileges:true]`.
- **Status (2026-12-06, SC-1 pass): fixed, with one deliberate exception.**
  - api and worker run as uid 10001 with `cap_drop: [ALL]`; the worker adds back only `NET_RAW` for nmap.
  - The worker's source, intelligence and scripts mounts are now `:ro`; writing to `/app` fails with "Read-only file system". Celery beat's schedule moved to `/tmp`.
  - The API has `no-new-privileges`. The worker does not, because it would block nmap's file capability (tested; see SC-1).
  - **Accepted trade-off (2026-12-06):** the worker runs without `no-new-privileges` because nmap needs raw sockets for SYN scans. They come from a `cap_net_raw+eip` file capability on the nmap binary, and `no-new-privileges` stops exec from granting file capabilities ("Couldn't open a raw socket"). The exposure is limited:
    - The container's bounding set holds only `NET_RAW`, so no binary in it can gain anything more.
    - nmap is the only file with a capability.
    - The process runs as uid 10001 with the source mounts read-only.

    The alternative, a connect scan without raw sockets, would lose SYN scanning. Recorded as accepted, not as an open finding.
  - The API's own bind mount stays writable, for `uvicorn --reload` in development; the API runs no scanners.
  - Postgres, Redis and Juice Shop containers were not changed.

**DI-3 [MEDIUM] `docker-compose.yml:5-6, 16-22` — Redis has no authentication and Postgres uses `postgres/postgres`, on the same network as Juice Shop.**
- **Description:** This applies to both the self-hosted default network and the demo's `private` network. Juice Shop is a deliberately vulnerable app with SSRF-style challenges. Anything that can talk to Redis can enqueue Celery tasks or tamper with results. `run_scan` re-validates targets, which limits the impact.
- **How confirmed:** Read the Compose files.
- **Fix:** Set Redis `requirepass` and a real Postgres password from `.env`, and put the target on its own network that only the worker joins.

**DI-4 [MEDIUM] `backend/start.sh:5`, `frontend/Dockerfile:7` — Development servers are the default runtime.**
- **Description:** The self-hosted API runs `uvicorn --reload` and the frontend runs `vite` (dev server). The demo overlay correctly overrides both.
- **How confirmed:** Read the files.
- **Fix:** Make production commands the default and move reload or dev mode into the override example.

**DI-5 [LOW] `backend/app/main.py:24-28` + Alembic — Two schema authorities.** `create_all` at API startup can create tables that Alembic then believes it owns. Notes record this already caused a real migration problem in the past.
- **How confirmed:** Read the code.
- **Fix:** Remove `init_db()` and rely on Alembic only.

**DI-6 [LOW] `backend/app/config.py:6` — `SECRET_KEY` is generated and documented but never used.**
- **How confirmed:** grep.
- **Fix:** Remove it, or document why it exists.

### 4. Repo Hygiene (GitHub)

**RH-1 [MEDIUM] GitHub `main` has no branch protection or rulesets, and the repository is PUBLIC.**
- **Description:** Force pushes and unreviewed, CI-failing pushes to `main` are possible.
- **How confirmed:** `GET repos/Ayaan1911/Argus-Sentinel/branches/main/protection` → 404 "Branch not protected"; `GET …/rulesets` → `[]`.
- **Fix:** Protect `main`: require PRs, require the `backend` and `frontend` checks, block force-push and deletion.

**RH-2 [MEDIUM] Dependabot alerts and security updates are disabled, and there is no code scanning.**
- **How confirmed:** `GET …/dependabot/alerts` → 403 "Dependabot alerts are disabled"; `security_and_analysis.dependabot_security_updates = disabled`; `GET …/code-scanning/alerts` → 404 "no analysis found".
- **Fix:** Enable Dependabot alerts and updates (pip, npm, docker, github-actions) and CodeQL.

**RH-3 [MEDIUM] No `SECURITY.md` / security policy.**
- **Description:** This is a public security tool that invites outside contributions (including data that is rendered as links, per AS-4), with no private disclosure channel.
- **How confirmed:** The file is absent and `securityPolicyUrl` is empty.
- **Fix:** Add a `SECURITY.md` with a private reporting route (GitHub private vulnerability reporting), supported versions and response expectations.

**RH-4 [LOW] Git history — A `.env` was committed in `7b480e2` (2026-06-08) and removed in `a96cc46` (2026-09-09).**
- **Description:** Values were checked in masked form only. It contained **only defaults and placeholders** (`postgres:postgres` DSN, `redis://redis:6379/0`, `SECRET_KEY=change-me-in-production`, `ENVIRONMENT=development`). Gitleaks over **all branches** (105 commits scanned, about 108 MB): **no leaks**. GitHub secret scanning: enabled, push protection enabled, 0 alerts.
- **Conclusion:** No real secret needs rotating and no history rewrite is required for secrets. The default Postgres password from that file is still the live default (DI-3) and should be changed in config.
- **Fix (optional):** `frontend/node_modules` was committed (`498b31b`/`fd0afcb`) and later untracked (`a24726f`), which leaves the pack at 47.6 MiB. A `git filter-repo --path frontend/node_modules --invert-paths` would shrink it. That is cosmetic, needs a force-push and needs every clone refreshed.

**RH-5 [LOW] Documentation overstates security and accuracy.** See table A2: "Hardened by default", "every endpoint except /health requires a key", "not a flat default" scores, and stale test counts in CONTRIBUTING.md and CLAUDE.md. For a resume project, these are the claims a reviewer will test first.
- **Fix:** Correct them after the fixes land.

**Repo files:** `LICENSE` (MIT, © 2026 Ayaan1911) matches the GitHub-detected license. `CONTRIBUTING.md` is accurate apart from the test counts. `SECURITY.md` is missing (above).

### 5. Core Logic (correlation, reasoning, confidence)

**CL-1 [HIGH] `backend/app/engines/reasoning.py:50` — Nuclei severity is read from the wrong field, so every vulnerability is scored 1.0 / informational.**
- **Status (2026-12-06, follow-up pass): fixed** on this branch. The engine now reads `info.severity`, which was checked against 23 real Nuclei records captured from Juice Shop and scanme.nmap.org; none had a top-level `severity`. The invented fixture keys were removed. `tests/test_nuclei_severity.py` adds a regression built on a real captured record, including an end-to-end check that a critical finding is stored as critical. Findings already stored in a database were not re-scored.
- **Description:** `finding_data.get("severity")` looks at the top level of the Nuclei JSONL record, but Nuclei puts severity in `info.severity`. Consequences:
  - Every Nuclei finding gets base 1.0, so critical vulnerabilities are stored and displayed as **informational**.
  - They can never count toward `multiple_high_severity` (which needs ≥ 6.1).
  - The maximum a Nuclei finding can reach is 3.0 / "low", via `outdated_stack_with_vuln` (+2.0).

  This is the same bug class as the earlier "rule that structurally can never fire".
- **How confirmed:**
  1. Ran the real `FindingProcessor` on Nuclei-shaped records with `info.severity` = critical, high and low. All three gave `risk_score=1.0, severity=informational`.
  2. Ran a **real scan of Juice Shop** on the rebuilt stack. It completed in about 2 minutes with all 4 stages `success` and 6 findings. The stored Nuclei `raw_data` has `info.severity` and **no** top-level `severity`. (All 4 Juice Shop Nuclei hits were `info`-level, so this particular scan shows the correct number by coincidence.)
  3. The test that should catch this, `backend/tests/test_processor_vuln_matching.py:24-27`, places `"severity"` at **both** levels, which hides the bug. The "verbatim" real line in `test_scan_tasks.py` has only `info.severity`, but that test asserts correlation labels, not scores.
- **Fix:** Read `finding_data.get("info", {}).get("severity")`, map `info` → informational, and add a regression test that feeds the verbatim Nuclei line and asserts the base score.

**CL-2 [MEDIUM] `backend/app/engines/reasoning.py:54-61` — The four vulnerability modifiers are dead code.**
- **Description:** `publicly_exploitable`, `authentication_required`, `affects_multiple_targets` and `mitigating_control_present` are never produced by any scanner or the processor.
- **How confirmed:** grep across `backend/app` and `tests`: the only producer is `tests/test_reasoning.py`.
- **Fix:** Derive them from Nuclei and intelligence data, or delete them and stop describing them in the README.

**CL-3 [MEDIUM] `backend/app/engines/confidence.py:33-44`, `backend/app/scanners/processor.py:98-102` — Confidence is effectively constant.**
- **Description:** None of the evidence inputs (`corroborating_items`, `banner_confirmed`, `version_confirmed`, `multiple_probes`, `attack_pattern`) is produced by any scanner. The library-match bonus (+0.10) fires every time, because the processor replaces `None` with `{}` before calling the engine, which checks `is not None`. Every Nuclei finding is therefore 1.0 / "confirmed", including findings with no library match.
- **How confirmed:** The live Juice Shop scan stored confidence 1.0 on three Nuclei findings whose `technical_impact` is "Unknown" (no match). Direct processor run: an unmatched critical finding → confidence 1.0.
- **Fix:** Pass `None` when there is no match, and either produce the evidence signals or remove them.

**CL-4 [LOW] `backend/app/routers/intelligence.py:58` — `str.rstrip` is used as if it removed a suffix.** `"services".rstrip("ies").rstrip("s")` → `servic`, and `vulnerabilities` → `vulnerabilit`. These labels appear in the Intelligence UI search results.
- **How confirmed:** Live `/intelligence/search` returned types `['servic', 'technology', 'vulnerabilit']`.
- **Fix:** Use a mapping, or `removesuffix`.

**CL-5 [LOW] `backend/app/scanners/utils.py:7` — The `strip_ansi` regex is malformed and strips nothing.**
- **Description:** An escaped backslash inside the raw string breaks the pattern. Python emits `FutureWarning: Possible nested set`, which shows up during pytest.
- **How confirmed:** `strip_ansi('\x1b[31mred\x1b[0m')` returned the input unchanged.
- **Fix:** `re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')`.

**CL-6 [LOW] `backend/app/engines/correlation.py:142-157` vs `backend/app/routers/findings.py:90-102` — Combined risk is computed twice, in two places.** The engine's `combined_risk_level` and `summary` are discarded and the summary endpoint re-implements the rule. They agree today, but they will drift.
- **How confirmed:** Read the code.
- **Fix:** Keep one implementation.

---

## Already correct — re-verified in this pass

Only items actually checked in this pass are listed here.

- **No shell injection surface.**
  - All subprocess execution goes through `asyncio.create_subprocess_exec(*argv)` in `scanners/utils.py:71`. There is no `shell=True`, `os.system` or `create_subprocess_shell` anywhere in `backend/app`, `scripts` or `tests` (grep).
  - subfinder takes the target as the argument of `-d`, nuclei takes each target after `-u`, and httpx takes URLs on stdin.
  - Binary paths are absolute.
  - The only weaker spot is nmap's positional targets (AS-7).
- **SSRF validation on every scan-creation path.**
  - The single API entry point (`POST /scans/`) validates in the Pydantic schema.
  - The Celery task re-validates the root target (`_checked_root`) before each stage, and re-checks every discovered host (`_check_scope`) at each handoff. A task pushed directly into Redis is still validated.
  - Live: loopback, `169.254.169.254`, `10.0.0.1`, `localhost` (resolves to `::1`), `[::1]` and `2130706433` were all rejected with 422. The gaps are only those listed in AS-2 and AS-3.
- **Demo target lock is airtight in code and config.**
  - With `DEMO_MODE`, `validate_scan_target` returns early and accepts only `juice-shop` (`schemas/scan.py:27-38`).
  - The worker also gets `DEMO_MODE=true` (`docker-compose.demo.yml:106`), and its `_check_scope` only admits `host == "juice-shop"` for that root.
  - All read and list routes filter on `is_demo`, and delete is refused in demo mode.
  - The worker sits only on the `internal: true` network, and CI enforces the overlay shape (`scripts/check_demo_compose.py`, run in CI step "Check public demo isolation").
  - *Not live-tested in this pass:* the demo network's egress isolation. Notes record a 2026-11-17 rehearsal; this audit verified it by config and CI only.
- **Every API route has auth.** All 18 `/api/v1/*` operations, enumerated from the live OpenAPI schema, are mounted under `dependencies=[Depends(verify_api_key)]`. Live: no key → 401, wrong key → 401. Only `/health` (by design) and the docs endpoints (AS-5) are open.
- **CORS is correctly restricted.** Live preflight from `https://evil.example` → 400 with no `Access-Control-Allow-Origin`. `http://localhost:5173` → 200 and echoed. `allow_credentials=False`.
- **Rate limit values have not drifted.** 5/min self-hosted (6th request → 429 live) and 3/min plus a daily ceiling in demo mode (code).
- **DB and Redis are not published** in either Compose file (the override example is opt-in and gitignored). Demo: only Caddy publishes 80/443.
- **No SQL injection.** All queries are ORM or SQLAlchemy expression-based. The only `text()` is the constant `SELECT 1` in `/health`. Scripts use ORM sessions.
- **Scan-derived content is rendered safely.** No `dangerouslySetInnerHTML`, `innerHTML` or `eval` anywhere in `frontend/src`. Titles, hostnames, headers and Nuclei data are rendered as React text, and `raw_data` via `JSON.stringify` inside `<pre>`. The only attacker-influenceable `href` is the library-link issue in AS-4.
- **npm dependencies are clean.** `npm audit` → 0 vulnerabilities (lockfile-based), and CI enforces `npm audit --audit-level=low`.
- **No secrets in git history** (gitleaks across all branches; masked inspection of the historical `.env`). `.env`, `frontend/.env` and `notes.md` are gitignored, and secret scanning with push protection is on.
- **CI handles secrets safely.** It uses no secrets, triggers on `pull_request` (not `pull_request_target`), and the repository's default workflow token permission is `read`.
- **The ORM mutation-detection fix holds.** `scan_tasks.py:196` still copies `reasoning_breakdown` before correlation. Final severity and business impact are persisted after correlation. `test_every_correlation_rule_fires_through_the_real_pipeline` passes: all six rules come out the other end as stored modifiers.
- **Test suites pass.** Backend: **143 passed**, Postgres-backed tests included (Docker available). Frontend: **25 passed**.
- **Real end-to-end scan works.** On a fresh `--build` of the current tree (isolated project, loopback-only), a Juice Shop scan completed with all four stages `success`. Zero correlations is the expected result for that target.

---

## Method and evidence notes

- A separate Compose project `argus-audit` was built from the working tree (`docker compose up --build`) with the API on `127.0.0.1:18700` and Juice Shop unpublished. It was torn down with `down -v` afterwards. The existing `argus-demo-check` project was not touched.
- The API key was read from the local `.env` into a shell variable and never printed. Historical `.env` values were inspected with values masked.
- Tools:
  - pip-audit 2.10.1, run against `requirements.txt` and the image's exact `pip freeze`
  - npm audit
  - Trivy (latest image) against the built API image
  - gitleaks (latest image, `--log-opts=--all`)
  - Bandit
  - `gh api` for repository settings
  - targeted Python probes against the real modules
- One accidental side effect: the probe of `100.100.100.200` dispatched a real scan task. I restarted the worker within seconds and deleted the scan row.
