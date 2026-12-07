# Argus Sentinel

![License](https://img.shields.io/badge/license-MIT-blue)
![Python](https://img.shields.io/badge/python-3.11-3776AB)
![React](https://img.shields.io/badge/react-18-61DAFB)
![Docker](https://img.shields.io/badge/docker-compose-2496ED)

[![CI](https://github.com/Ayaan1911/Argus-Sentinel/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Ayaan1911/Argus-Sentinel/actions/workflows/ci.yml?query=branch%3Amain)

[Measured project metrics](docs/METRICS.md)

Argus Sentinel is a self-hosted web recon tool: point it at a target and it runs subfinder, httpx, nmap, and nuclei in a real sequential pipeline, then a correlation/reasoning engine turns the raw output into risk-scored findings — each with an explained "why" and guidance tailored to who's reading it. Built for authorized testing of owned/permitted targets, with a bundled OWASP Juice Shop container as the default safe local target.

The landing page, scan workspace, finding details, and intelligence library share a paper, ink, and rust editorial interface. The completed scan views show real findings and explained risk scores from the bundled Juice Shop target.

## What It Does

- **Real sequential recon pipeline** — subfinder discovers subdomains, httpx confirms which are actually live and fingerprints their technology, and nmap/nuclei then only scan what httpx confirmed live — not four tools fired blind and independently.
- **Scan-history diffing** — rerun a target and every scan is compared against a previous one: what's **NEW**, what's **RESOLVED**, and what **CHANGED** (old and new risk score side by side). Pick any earlier scan of the same target to compare against.
- **Correlation & reasoning scoring engine** — every finding ships with a `reasoning_breakdown`: a base score plus labeled modifiers (e.g. internet-facing, password auth enabled, outdated version, default port) and any cross-finding correlation rules that fired, so you see *why* a score is what it is, not just a severity label.
- **Audience-specific guidance** — the same finding reads differently for a Student, Developer, Bug Bounty Hunter, Pentester, or Security Professional; pick who's reading and the guidance adapts.
- **45-entry intelligence library** — a real, verified JSON knowledge base (23 services, 13 technologies, 9 vulnerability classes) the scoring engines actually read from at scan time, and browsable directly in the UI.
- **Dashboard** — latest scan status, per-scan severity and top findings, comparison with the prior completed scan of the same target, and paginated scan history. Historical totals are labelled separately so repeated findings across runs are not mistaken for current exposure.
- **Hardened by default** — API-key auth with the key kept server-side (never in the browser bundle), SSRF target validation, rate-limited scan creation, restricted CORS, and every published port bound to `127.0.0.1` (Postgres, Redis and Juice Shop not published at all). The UI is served with a strict Content-Security-Policy and self-hosted fonts (nothing is loaded from a third party), every container drops all Linux capabilities (the worker keeps only `NET_RAW`, for nmap), and the API, frontend, Postgres and Redis run with a read-only filesystem and memory limits. Postgres and Redis have generated passwords, Juice Shop sits on a network only the scanner can reach, and the scanner worker sits behind a firewall that refuses loopback, metadata, private and Docker-network addresses however a name resolves. An optional demo mode scans only bundled Juice Shop on an isolated worker network and prunes demo scans after 24h (see [DEMO_DEPLOYMENT.md](DEMO_DEPLOYMENT.md)).

## Quick Start

```bash
git clone https://github.com/Ayaan1911/Argus-Sentinel
cd Argus-Sentinel
bash scripts/setup.sh
docker compose up --build -d
```

`scripts/setup.sh` creates `.env` from `.env.example` with a randomly generated `API_KEY`, `SECRET_KEY`, `POSTGRES_PASSWORD` and `REDIS_PASSWORD` — there's no manual editing step for a normal local dev setup. The browser never sees the key: the UI calls same-origin `/api`, and the frontend server proxies those requests to the API, adding `X-API-Key` server-side from `.env` at runtime. The only real prerequisite is Docker itself (`docker compose version` to confirm you have the Compose plugin).

| Service | URL |
|---|---|
| Frontend | http://localhost:5173 |
| API | http://localhost:8000 |
| API docs | http://localhost:8000/docs (off by default; see below) |

Both are bound to `127.0.0.1`, so they are reachable from this machine only. Juice Shop, Postgres and Redis are not published to the host; the containers reach each other on the internal Docker network. To serve on a LAN or behind a reverse proxy, or to reach Juice Shop/Postgres/Redis from the host for debugging, see [`docker-compose.override.yml.example`](docker-compose.override.yml.example). Read its warning first: the frontend port adds the API key to every request, so whoever can reach it can use the whole app. That also means everyone using one frontend **shares one rate-limit bucket**: the limiter keys on the `X-API-Key` header, which the proxy sets to the same value for every browser, so scan creation is limited to 5 per minute in total, not per person. (The public demo has no key and limits per client address instead.)

The frontend container serves the built UI as static files from unprivileged nginx (non-root, read-only filesystem, no Linux capabilities, listening on 8080 inside the container and published as `127.0.0.1:5173`). The same nginx proxies `/api/` to the API and sets `X-API-Key` from the container's runtime `API_KEY`, replacing any `X-API-Key` the browser sends; the container refuses to start if `API_KEY` is empty. Rebuild it after frontend changes with `docker compose up --build -d`. To work on the UI with hot reload, use the separate development setup instead: `docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build -d` (Vite dev server, runs as root, same address; contributors only).

The interactive API docs (`/docs`, `/redoc`) and the OpenAPI schema (`/openapi.json`) are **off by default**, because they list every operation without a key. To turn them on for local development, set `API_DOCS_ENABLED=true` in `.env` and restart the `api` container. Only `1`, `true`, `yes` and `on` (any case) enable them; anything else, including a typo or an unset variable, leaves them off. They stay off in demo mode (`DEMO_MODE=true`) whatever the variable says.

Calling the API directly (other than `/health`, which answers only `ok` or `degraded`) requires the `X-API-Key` header, matching the `API_KEY` in `.env`. Run a scan against the bundled Juice Shop instance to see real output end to end:

```bash
curl -X POST http://localhost:8000/api/v1/scans/ \
  -H "X-API-Key: $(grep '^API_KEY=' .env | cut -d= -f2-)" \
  -H "Content-Type: application/json" \
  -d '{"target": "juice-shop"}'
```

> **Upgrading from a version before 2026-12-06? Rotate your API key.** Older setups copied `API_KEY` into `frontend/.env` as `VITE_API_KEY`, which put it in the JavaScript served to every browser that opened the UI, and the ports were published on all interfaces. Treat that key as exposed: generate a new `API_KEY` in `.env` (for example `openssl rand -hex 32`) and delete `frontend/.env`, which is no longer used. The Vite dev server (`docker-compose.dev.yml`) refuses to start while `VITE_API_KEY` is still set; the default frontend image reads no build-time key at all.

> **Upgrading from a version before 2026-12-07? Give Postgres and Redis passwords.** Compose now builds `DATABASE_URL` and `REDIS_URL` from `POSTGRES_PASSWORD` and `REDIS_PASSWORD` in `.env`, refuses to start without them, and the API and worker refuse placeholders and anything under 32 characters. Postgres applies `POSTGRES_PASSWORD` only when its data volume is first created, so an existing database keeps the password `postgres` until you change it, in this order:
>
> ```bash
> # 1. Add two random values to .env, and delete its old DATABASE_URL and REDIS_URL lines
> printf 'POSTGRES_PASSWORD=%s\nREDIS_PASSWORD=%s\n' "$(openssl rand -hex 32)" "$(openssl rand -hex 32)" >> .env
> # 2. Change the password inside the running database (nothing is printed)
> printf "ALTER USER postgres PASSWORD '%s';\n" "$(grep '^POSTGRES_PASSWORD=' .env | cut -d= -f2-)" \
>   | docker compose exec -T db psql -U postgres -d argus -v ON_ERROR_STOP=1 -q
> # 3. Restart so every service picks up the new values
> docker compose down && docker compose up --build -d
> ```
>
> Redis keeps no data across restarts, so it needs nothing beyond step 1. Use hex values (as above) so they are safe inside a URL. The same release also moves Juice Shop onto its own network and puts the worker behind the egress guard (below); both come with `up --build`. After a direct `docker restart` of the guard, restart the worker too (`docker compose restart egress-guard` does both).

> **Upgrading with scans already stored? Strip target content from them.** Scans saved before 2026-12-06 kept Nuclei's full request and response, its extracted values and curl command, and nmap's script output, and the API and the finding page showed them. That can include a secret a template found, such as a `.env` body. New scans keep only the proof. Run this once after upgrading (it is a dry run without `--apply`, and a second run changes nothing):
>
> ```bash
> docker compose run --rm -e PYTHONPATH=/app worker python /scripts/strip_scanner_content.py --apply --vacuum
> ```
>
> `--vacuum` matters on an existing install. An UPDATE in Postgres leaves the old row version in the table file until the table is vacuumed, so without it the content you just stripped is still on disk. `--vacuum` runs `VACUUM FULL` on the findings table, which rewrites it without the old versions (it locks that table while it runs, a second or two on a normal database). It is housekeeping, not forensic erasure: Postgres's write-ahead log may still hold older copies until its segments are recycled, which happens on its own as new ones are written; database backups, volume snapshots and the storage layer underneath are not touched, so purge old backups yourself if they matter.

The two commands above (`scripts/setup.sh`, then `docker compose up`) are how you see Argus Sentinel running — it's self-hosted by design, so there's no hosted instance to visit. Everything below is captured from a real local stack.

## See It Run

A real scan, recorded end to end: target submitted, the pipeline runs, and the finished Scan Detail page comes back with per-tool results and scored findings. (Per-tool `stage_status` is written when the pipeline finishes, so the stage pills appear on completion rather than ticking over one by one.)

The recordings below document real scanner output and interactions. They show the earlier visual theme; the current interface uses the editorial design across every route.

![Recording of submitting a juice-shop scan, the in-progress view, and the completed Scan Detail page](docs/screenshots/scan-flow.gif)

### Scan-history diffing

Two real scans of `scanme.nmap.org`, compared: two ports/checks that newly appeared, five that were resolved, and two whose risk score changed between runs (`0.0 → 2.0`).

![Scan comparison view showing 2 new, 5 resolved, and 2 changed findings between two real scans of scanme.nmap.org](docs/screenshots/scan-diff.jpg)

### Why this risk score + audience-specific guidance

A real finding from a real scan of `scanme.nmap.org`: SSH on port 22, OpenSSH 6.6.1 with password auth enabled. Base score 7.0, then five reasoning modifiers from what nmap actually reported, plus the `internet_facing_ssh_weak_auth` correlation rule (+2.5). The total is +8.5, so the final score is capped at 10.0 CRITICAL. It's shown as a **Student** (left) and as a **Pentester** (right): the score and evidence stay fixed, and the guidance changes for who's reading.

<p>
  <img src="docs/screenshots/persona-student.jpg" width="49%" alt="Finding Detail for SSH on port 22 with the Student persona selected: a plain-language explanation">
  <img src="docs/screenshots/persona-pentester.jpg" width="49%" alt="The same finding with the Pentester persona selected: offensive testing guidance">
</p>

## Why Self-Hosted, Not a Hosted Service

There's no shared "run your scan on our infrastructure" option, and that's deliberate, not a limitation waiting to be lifted. Once you self-host, nothing about what you scan — targets, findings, timing, anything — ever touches infrastructure this project controls, by construction. There's no telemetry phoning home and no shared backend to design access controls for in the first place. If you want to try the tool before self-hosting it, the bundled Juice Shop container gives you a real, safe, fully-featured scan target from the first `docker compose up` — see Quick Start above.

## Architecture and Scan Flow

The frontend submits and reads scans through FastAPI. The API creates a scan record in PostgreSQL and queues the work in Redis; a Celery worker runs the tools and saves the results.

```mermaid
flowchart LR
    UI["React / Vite frontend"]
    API["FastAPI API"]
    REDIS[(Redis task queue)]
    DB[(PostgreSQL 15: scans and findings)]
    KB["argus-intelligence JSON library"]
    TARGET["Authorized scan target (Juice Shop locally)"]

    subgraph WORKER [Celery worker]
        direction TB
        TASK["Run scan task"] --> SF["Subfinder: discover names"]
        SF -->|"target + safe discoveries"| HX["httpx: liveness and technology"]
        HX -->|"target + live discoveries"| NM["Nmap: ports and services"]
        NM -->|"same hosts; live URLs when known"| NU["Nuclei: template checks"]
        SF -.-> RAW["Collect raw findings"]
        HX -.-> RAW
        NM -.-> RAW
        NU --> RAW
        RAW --> FP["Finding processor: reasoning and confidence"]
        FP --> CORR["Correlation rules and final scores"]
    end

    UI -->|"submit scan, poll status, read findings"| API
    API -->|"JSON responses"| UI
    API -->|"create scan and query results"| DB
    API -->|"enqueue scan ID, target, audience"| REDIS
    REDIS -->|"deliver task"| TASK
    TASK -->|"running and stage status"| DB
    HX -->|"HTTP probes"| TARGET
    NM -->|"port and service probes"| TARGET
    NU -->|"template requests"| TARGET
    KB -->|"matching entries and guidance"| FP
    CORR -->|"persist findings and final status"| DB
```

`httpx` probes the submitted target and discovered names that pass the scope check. Nmap runs next, then Nuclei; both receive the submitted target plus discovered names that `httpx` confirmed live. Findings from all four tools feed the reasoning and confidence engines, followed by cross-finding correlation. The worker stores scored findings in PostgreSQL, and the API serves them to the frontend. Subfinder discards names with no A or CNAME record. Passive in-scope CNAME findings can still be retained without sending an unresolved host to an active scanner. Per-tool outcomes are saved in `stage_status` when the scanner stages finish; a failed stage makes the overall scan `failed` while preserving any partial findings.

## Scoring: Correlation, Reasoning, and Confidence

Raw scanner output alone isn't a finding — it's an input. Three engines turn it into something explainable:

- **Reasoning Engine** — assigns a deterministic base risk score per finding type (port/service, vulnerability, technology, subdomain), then applies labeled modifiers (internet-facing, no authentication, outdated version, admin panel exposed, WAF detected, etc.) sourced from the scanner's raw output and the matching intelligence library entry. Every score ships with a `reasoning_breakdown` array showing exactly which modifiers fired and why.
- **Correlation Engine** — looks across all of a scan's findings together, not just one at a time, and adds a modifier on top of a finding's own reasoning score when a specific combination shows up. There are six rules, each driven only by signals the four scanners actually produce:

  | Rule | Fires when | Modifier | Seen on a real scan? |
  |---|---|---|---|
  | `internet_facing_ssh_weak_auth` | nmap sees SSH on a public IP and `ssh-auth-methods` lists `password` | +2.5 | ✅ scanme.nmap.org |
  | `outdated_stack_with_vuln` | nmap/httpx detect a version below the library's `min_secure_version`, and nuclei reports a vulnerability in the same scan | +2.0 per vuln | ✅ scanme.nmap.org (OpenSSH 6.6.1) |
  | `open_database_no_auth` | nmap's `redis-info` gets server info back from Redis without credentials | +3.0 | Checked against a real auth-less Redis; no public target scanned |
  | `admin_panel_exposed` | httpx finds a live URL whose path or page title looks like an admin/login panel | +1.5 | Pipeline-tested only |
  | `subdomain_takeover_critical` | subfinder finds a subdomain CNAME'd to a known third-party host that no longer resolves | +3.0 | Pipeline-tested only |
  | `multiple_high_severity` | ≥3 findings scoring ≥6.1 (raises the scan's combined risk, not any single finding) | +1.5 | Pipeline-tested only |

  "Pipeline-tested" means a Postgres-backed test feeds real-shaped tool output through the actual scanner parsers, scoring, and storage, and checks the modifier comes out the other end (`test_every_correlation_rule_fires_through_the_real_pipeline`). The bundled Juice Shop target triggers none of them, which is correct: it has no SSH or database ports, nmap can't version its Node service, and its title isn't an admin page.
- **Confidence Engine** — separately scores how *certain* a finding is (the scanner's reliability, plus 0.10 when the finding matched an intelligence-library entry; nothing else feeds it), independent of how severe it is — a finding can be high-confidence and low-severity, or the reverse.

All three are backed by **`argus-intelligence/`**, a 45-entry JSON knowledge base (23 services, 13 technologies, 9 vulnerability classes) that the scoring engines look up by scanner-reported name/product — not a hardcoded lookup table inline in the scoring code.

## Security Posture

- **Authentication** — every API endpoint except `/health` requires a valid `X-API-Key` header; requests without one get a `401`. The key lives only in `.env` and the frontend container's runtime environment; its nginx adds it to proxied `/api` requests (overwriting any key the browser sends) and the container will not start without it. It is never a build argument or `VITE_*` variable, so it is in no served file and no image layer. In demo mode no key is required (a key on a public site would be public); see [DEMO_DEPLOYMENT.md](DEMO_DEPLOYMENT.md).
- **Network exposure** — the frontend and API ports are bound to `127.0.0.1`; Postgres, Redis and Juice Shop are not published. The containers are split over four Compose networks: `web` (frontend and API only, so the frontend reaches nothing else), `data` (internal; API, Postgres, Redis and the egress guard, so Postgres and Redis have no route to the internet or the frontend), `target` (internal; Juice Shop alone, only the guard joins it) and `egress` (the guard's only way out). `scripts/check_network_paths.py` tries every one of those paths from inside each container, and CI runs it. Postgres and Redis require generated passwords (`POSTGRES_PASSWORD`, `REDIS_PASSWORD`).
- **SSRF target validation** — submitted targets are resolved and rejected with a `422` before any scan is dispatched if they resolve to a loopback, link-local (including the `169.254.169.254` cloud metadata address), private, reserved, or multicast address. The bundled `juice-shop` container is explicitly allowlisted as the intended local target.
- **Rate limiting** — scan creation (`POST /api/v1/scans/`) is limited to 5 requests/minute, and every other route to 1,200/minute (300 in the demo). Self-hosted, all requests that carry the real API key share one bucket (the UI's nginx adds the key for every browser, so every browser shares it); a request with no key or a wrong one is counted against its own address instead and cannot use up that bucket. In the demo the bucket is the visitor's address, 3 scans/minute.
- **Stored evidence, not content** — a finding keeps proof that something is exposed (template ID, the template's info block, matched URL, matcher name, timestamp), never what was exposed: response and request bodies, extracted values, curl commands and nmap script output are dropped before saving.
- **CORS** — restricted to the origins listed in `ALLOWED_ORIGINS` (`.env`), not wide open.
- **Image scanning** — CI scans the four images this repository builds with Trivy and fails on any CRITICAL: **0 CRITICAL in every image Argus builds**. The images it pulls (Postgres, Redis, Juice Shop, Caddy) are scanned for information only. `postgres:15-alpine` has one CRITICAL (CVE-2025-68121, in the Go standard library of the `gosu` binary); Argus runs the container as the `postgres` user from the start, so `gosu` is never executed. Juice Shop is deliberately vulnerable and isolated. Numbers and evidence: `SECURITY_AUDIT_2026-12-06.md`, "Image scans".
- **Least-privilege containers** — the API and worker run as an unprivileged user with every Linux capability dropped. The worker gets back only `NET_RAW`, which the nmap binary alone holds as a file capability, so nmap still runs real SYN scans.
- **Target validation** — a scan target is accepted only if it is, or every A and AAAA record of it resolves to, a public address. Loopback, private (RFC 1918), link-local (including the 169.254.169.254 cloud metadata address), shared/CGNAT (100.64.0.0/10, which holds Alibaba's metadata address), 192.0.0.0/24 (Oracle's), 0.0.0.0/8, multicast, reserved, documentation and benchmark ranges, and their IPv6 equivalents (`::1`, `::`, fc00::/7 including AWS's fd00:ec2::254, fe80::/10, IPv4-mapped and NAT64/6to4/Teredo forms) are refused, and so is a name with even one such record. Numeric spellings that tools read differently (`2130706433`, `0x7f.1`, `0177.0.0.1`, `127.1`) are refused outright. Subdomains found by subfinder are resolved again and screened before httpx, before nmap and before nuclei, so a name that starts pointing at an internal address after the scan is queued never reaches a scanner. Each stage's `stage_status` records how many hosts were dropped before it ran, and why (`dropped.reasons`). Each scanner resolves the name once more itself, which is why the worker also sits behind the egress firewall below.
- **Worker egress firewall** — the scanner worker has no network of its own. It shares the namespace of a small `egress-guard` container (`egress-guard/`, pinned Alpine, the only `NET_ADMIN` in the stack, no ports, read-only) whose firewall rejects everything the worker sends to loopback, link-local and metadata addresses (169.254.169.254, 100.100.100.200, 192.0.0.192, fd00:ec2::254), private ranges, CGNAT, multicast and reserved space, every connected Docker subnet and its gateway, IPv4 and IPv6, **whatever name resolved to it**. That closes the DNS-rebinding gap the application checks cannot: a hostile resolver answering "public" to Argus and "169.254.169.254" to a scanner is refused at the network. It allows only Redis (6379), Postgres (5432), Juice Shop, DNS and the public internet. The worker holds only `NET_RAW`, so it cannot change the rules. It fails closed: the guard's healthcheck passes only while the full rule set is loaded, and the worker does not start until it does (and is restarted with it). `scripts/check_egress_guard.py` proves all of this from inside the worker, and CI runs it on a Linux runner for the self-hosted and demo stacks. `egress-guard/blocked.txt` is kept identical to the application's block list by a test. It closes before it opens: the guard sets default-DROP for IPv4 and IPv6 as its first action, loads the full rules only once they build, and stays closed (and unhealthy) if they cannot; the worker also tests the firewall itself, from inside, at startup and before every scan, and refuses to scan (a failed `firewall` stage) if a connection that must be refused succeeds. What it does and does not contain: it stops SSRF and DNS rebinding through the application and contains the normal connections of Nuclei, httpx, subfinder and nmap. It does not contain a compromised scanner binary, or injected nmap arguments, because nmap holds `NET_RAW` and `--send-eth` writes raw frames below the firewall (the arguments are a fixed set plus a validated target after `--`, and a test pins that). That is a residual risk we accept, with `NET_RAW` the reason nmap can do SYN scans at all. Two more limits: the guard allows the three services above by address, so a hostile name that resolved to one of them would reach it (Redis and Postgres need their passwords, and the target is meant to be scanned), and a worker run outside Docker has none of this.
- **Passive scanning** — designed to be passive, and checked as such template by template. Nuclei runs exposure, misconfiguration and technology templates, minus every template whose requests exploit, bypass a control (including logging in), reach elsewhere, inject attack-shaped input, change state, read what an open database or service stores (status and version probes stay), or query a web application's data store for records (fixed files and pages it publishes stay). Each excluded tag and template ID has its reason in `backend/app/scanners/nuclei.py`. `scripts/check_passive_scope.py` reads every selected template for red flags (`--static`), records each template's ID, content hash and status in `scripts/passive_scope_manifest.json` (CI fails if the templates in the image differ from it, so a new or changed template is reviewed before it is scanned), and checks every request Nuclei sends to Juice Shop against the rule (an isolated Compose project, `docker-compose.passive-scope.yml`). This is a review of what templates send, not a guarantee: the request check covers HTTP templates against Juice Shop only, and a template that behaves differently against another target is not seen. Nuclei and httpx send a browser-like `User-Agent` (Chrome on Windows), so that sites do not turn a recognizable scanner away; it is set in `scanners/nuclei.py` and `scanners/httpx.py`, and a target's logs show a browser, not a scanner.

## Frontend

React 18 + Vite + Tailwind, calling the same-origin `/api/v1` over axios; the frontend's nginx proxies it to the API and adds the key. On a scan page, **Rescan** (self-hosted only) starts a new scan of the same target without waiting out the API's 24-hour reuse of a completed scan (`force_rescan` on `POST /api/v1/scans/`; the public demo refuses it with 403). A stage that skipped hosts shows a "N hosts dropped: ..." pill with the reasons (resolved to a blocked address, did not resolve, outside the target's domain):

| Page | Route | Purpose |
|---|---|---|
| Landing | `/` | Editorial overview with recorded finding and scan-diff examples; no live scan data or auth required |
| Dashboard | `/dashboard` | Latest scan, per-scan risk summary, scan comparison, and paginated history |
| New Scan | `/scan/new` | Submit a target + choose an audience persona |
| Scan Detail | `/scan/:scan_id` | Live per-tool `stage_status`, findings list, combined risk level — polls the scan while running and stops once it reaches a terminal status; for a target with prior completed scans, also offers a diff view showing what's new/resolved/changed/unchanged since a previous run |
| Finding Detail | `/scan/:scan_id/finding/:finding_id` | Full reasoning breakdown, attack patterns, recommended actions, audience-specific guidance for one finding |
| Intelligence Library | `/intelligence` | Browse the 45-entry services/technologies/vulnerabilities knowledge base directly |

Scan lists, completed-target history, and finding lists return 50 rows by default. Use `limit` (1–500) and `offset` (starting at 0) on their API endpoints to fetch later pages; the UI offers controls for this. Dashboard totals and scan summaries count all matching rows, not just the first page.

## Tech Stack

| Layer | Technology |
|---|---|
| API | FastAPI + Python 3.11 |
| Task queue | Celery + Redis |
| Database | PostgreSQL 15 (SQLAlchemy ORM, no raw SQL) |
| Frontend | React 18 + Vite + Tailwind CSS |
| Scanners | subfinder 2.17.0, ProjectDiscovery httpx 1.13.0, nmap 7.993, nuclei 3.11.1 with nuclei-templates 10.5.4, each pinned in `backend/Dockerfile` and checked against its published SHA-256 |
| Containers | Docker Compose |

## Real Scan Output

From an actual scan run against the bundled Juice Shop target (`target: "juice-shop"`) — not a fixture:

```json
{
  "status": "completed",
  "stage_status": {
    "subfinder": { "status": "success" },
    "httpx":     { "status": "success" },
    "nmap":      { "status": "success" },
    "nuclei":    { "status": "success" }
  },
  "finding_count": 4
}
```

| Type | Severity | Risk Score | Title |
|---|---|---|---|
| technology | low | 3.0 | Live Host: http://juice-shop:3000 |
| port | informational | 2.0 | Port 3000/tcp: ppp |
| vulnerability | informational | 1.0 | Public Swagger API - Detect: http://juice-shop:3000/api-docs/swagger.yaml |
| vulnerability | informational | 1.0 | Prometheus Metrics - Detect: http://juice-shop:3000/metrics |

subfinder correctly reports 0 real subdomains for `juice-shop` (it isn't a real internet domain — any passive-source hits get resolved and discarded if they don't actually exist in DNS). Risk scores vary by finding type and the specific data each scanner returned — not a flat default.

## Testing

```bash
cd backend && pytest        # with Docker available (the database tests start a throwaway Postgres)
cd frontend && npm test
```

The backend suite includes pure-Python unit tests for the scoring engines, scanner argv/output-parsing logic, and the intelligence-library schema validator, plus a real Postgres-backed integration suite (`test_routes.py`, `test_scan_tasks.py`) that spins up a throwaway Postgres container via Docker and exercises actual API routes and task orchestration end-to-end — those tests skip automatically if Docker isn't reachable (e.g. running the suite from inside a container itself with no Docker-in-Docker access) rather than silently passing on mocked data. The frontend suite covers the dashboard's latest-scan and history distinction, route scrolling, `ScanDetail`'s polling logic (`nextPollDelay`), the scan-diff comparison view, the reasoning-breakdown score math, and the New Scan form (demo-mode target lock, persona selection).

CI runs both suites on every push; the results, with the current counts, are on the Actions page, not copied here where they would go stale. For a database created before migration tracking, follow the guarded [legacy upgrade procedure](docs/LEGACY_DB_UPGRADE.md) after making a verified backup. See [measured metrics](docs/METRICS.md) for the historical scan-timing method and current checks.

## Known Limitations

- **Intelligence library coverage**: 45 entries across services/technologies/vulnerabilities. A finding whose scanner-reported name/product doesn't match an entry still gets a base reasoning score, just without library-sourced guidance.
- **nmap's outdated-version detection** only covers products it has a matching intelligence-library entry for (openssh, apache, nginx, mysql, postgresql, redis, mongodb) — an unlisted stack won't trigger "outdated version" modifiers even if nmap fingerprints it correctly.
- **MinIO Console is found only on a probed port.** The `minio_console` entry matches the console's page title and server name, which httpx reads. httpx probes 80, 443, 3000, 8000, 8080 and 8888 only, not MinIO's default console port 9001, and nmap reports 9001 as "Golang net/http server", which matches nothing. A console left on 9001 is therefore not reported.
- **httpx/nuclei port coverage**: beyond 80/443, only a fixed list of common alternate web ports (3000, 8000, 8080, 8888) is probed — a target on an uncommon port outside that list won't be found.
- **External target scanning** in normal self-hosted mode requires the `worker` container to have outbound internet access; passive sources like subfinder's reach third-party APIs. The public demo worker has no outbound route and scans only bundled Juice Shop.

---

The original product vision and design philosophy this project started from is in [ARGUS_SENTINEL.md](ARGUS_SENTINEL.md) — note that document predates the current implementation and describes a broader long-term scope than what exists today; this README is the accurate description of the current codebase.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for dev environment setup, running tests, code conventions, and PR expectations. **If you want to help without touching Python or React, adding a new entry to the intelligence library is the best first contribution** — see [argus-intelligence/CONTRIBUTING.md](argus-intelligence/CONTRIBUTING.md).

## License

MIT — see [LICENSE](LICENSE).
