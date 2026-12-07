# CLAUDE.md

This file is read automatically by Claude Code at the start of every session in this repo. Follow it before doing anything else.

## Session Start Protocol

1. Read `notes.md` first, if it exists, before reading any source code. Treat it as ground truth for what happened in prior sessions — decisions made, what was changed and why, what's still open.
2. Only re-read source files for whatever the current task actually touches. Do not re-scan the whole codebase from scratch if notes.md already covers the relevant context.
3. If notes.md doesn't exist yet, this is effectively session one — proceed normally and create it at the end of this session per the protocol below.

## 1. Project Overview

Argus-Sentinel is an automated web reconnaissance and risk-scoring tool: a user submits a target domain, the backend runs subfinder, httpx, nmap, and nuclei against it, and a custom correlation/reasoning engine turns raw scanner output into risk-scored findings with audience-specific guidance (drawing on a 45-entry JSON intelligence library of known services, technologies, and vulnerabilities). It's built to be a genuinely usable local recon tool — for authorized testing of owned/permitted targets, with a bundled juice-shop container as the default safe local target — not a toy demo.

## 2. Tech Stack

- Backend: Python, FastAPI, Celery (task queue), Redis (broker), PostgreSQL (via SQLAlchemy ORM), pytest
- Frontend: React, Vite, Tailwind CSS — Vitest test runner configured
- Scanning tools invoked as subprocesses: subfinder, ProjectDiscovery httpx (not Python's httpx library — do not confuse the two), nmap, nuclei. Versions (and the nuclei-templates release) are pinned with SHA-256 checks in `backend/Dockerfile`; nmap is built from the upstream source release into `/usr/local/bin`
- Deployment: Docker Compose (services: api, worker, frontend, db, redis, plus a bundled juice-shop target container). The default `frontend` is the static Vite build behind unprivileged nginx (`frontend/Dockerfile`, `frontend/nginx/`); the Vite dev server lives only in `docker-compose.dev.yml` / `frontend/Dockerfile.dev`

## 3. Architecture

**Backend** — `backend/app/`:
- `routers/` — FastAPI route handlers: `scans.py`, `findings.py`, `intelligence.py`
- `scanners/` — one file per external tool: `subfinder.py`, `httpx.py`, `nmap.py`, `nuclei.py`, plus `processor.py` and `utils.py` for shared helpers
- `engines/` — the scoring system: `reasoning.py`, `correlation.py`, `confidence.py`
- `intelligence/` — loader reading `argus-intelligence/{services,technologies,vulnerabilities}/*.json` (45 files) into the scoring engine
- `models/`, `schemas/` — SQLAlchemy models and Pydantic schemas
- `tasks/` — Celery tasks, primarily `scan_tasks.py` which orchestrates the scan pipeline

**Frontend** — `frontend/src/`:
- `pages/` — `Dashboard`, `NewScan`, `ScanDetail` (the findings workspace), `FindingDetail`, `Intelligence` (a knowledge-base browser)
- `components/`, `api/` (contains `client.js`, the axios instance)

**Not part of this repo** (do not build without explicit instruction — see Current Focus below): screenshots/gowitness, JS file extraction, secret detection, endpoint mining, subdomain takeover verification tooling, AI/OpenRouter summarization, PDF export. These were part of an earlier, different project direction and are explicitly out of scope now.

## 4. Conventions

- Scanner subprocess calls always use `create_subprocess_exec()` with an argv list — never `create_subprocess_shell()` or string-interpolated commands. This is a hard rule, not a style preference, given the security surface of this tool.
- All external tool binary paths are absolute (matching Dockerfile install locations), not resolved from PATH — this avoids a prior bug class (PATH shadowing between ProjectDiscovery's httpx and Python's httpx CLI).
- All target strings pass through a shared `normalize_target()` helper (in `scanners/utils.py`) before being used by any scanner, so the same target is never treated as different literal values by different tools.
- All DB access goes through the SQLAlchemy ORM — no raw SQL string interpolation.
- Error handling in scanner wrappers should distinguish binary-not-found, timeout, non-zero exit, and malformed output as separate cases, not a single generic catch-all.
- Reuse the existing `argus-intelligence/` JSON data for vulnerability/technology lookups rather than hardcoding new lookup tables inline.
- The API key never goes in a `VITE_*` (or any other build-time) variable or build argument: Vite ships those to the browser. The browser calls same-origin `/api/v1`; self-hosted, the frontend container's nginx (`frontend/nginx/default.conf.template`, rendered at start by the image's envsubst step) proxies `/api/` and sets `X-API-Key` from its runtime `API_KEY` with `proxy_set_header`, which overwrites any key the browser sent. The container refuses to start if `API_KEY` is empty or unsafe (`frontend/nginx/05-require-api-key.sh`, `25-verify-rendered-config.sh`). `frontend/vite.config.js`'s proxy and `VITE_API_KEY` guard serve only the dev overlay. Demo mode requires no key (`dependencies/auth.py`). `scripts/check_frontend_image.py` checks all of this on a built image (CI runs it).
- Python dependencies: edit `backend/requirements.in`, regenerate `requirements.txt` with the command in its header (hashes; the image installs with `--require-hashes`). Test-only packages go in `requirements-dev.txt`, never in the images. CI runs `pip-audit` on the lockfile.
- The UI is served with a strict CSP (`frontend/nginx/security-headers.conf`: no inline script or style, nothing from another origin). Fonts are npm packages (`@fontsource/*`), not Google Fonts; don't add a third-party script, style or font URL without changing that policy on purpose.
- All containers drop every capability and run as non-root where the image allows; the worker keeps only `NET_RAW`. The API mounts source read-only; `--reload` and a writable mount are in `docker-compose.dev.yml` only.
- **The worker has no network of its own.** `network_mode: service:egress-guard`: it shares the namespace of the `egress-guard` sidecar (`egress-guard/`), the only container with `NET_ADMIN`, whose firewall rejects loopback, metadata, private, CGNAT, link-local and every Docker subnet and gateway (IPv4 and IPv6) except Redis, Postgres and Juice Shop. `egress-guard/blocked.txt` must equal `scanners/utils.py`'s `_BLOCKED_NETWORKS` (a test checks). The worker waits for the guard's healthcheck and restarts with it; give it no `networks`, `dns` or `extra_hosts`, and never give it `NET_ADMIN`. After any change to the guard, the compose networks or the worker's capabilities, run `scripts/check_egress_guard.py` (CI does, self-hosted and demo). A direct `docker restart` of the guard strands the worker with no network; use `docker compose restart egress-guard`. The guard sets default DROP for IPv4 and IPv6 first and stays closed if the rules do not load, and the worker tests the firewall from inside at startup and before every scan (`egress_selftest.py`); `scripts/check_guard_failclosed.py` breaks the guard on purpose and checks that. **What it does not contain** (accepted residual risk, audit N-1): a compromised scanner binary or injected nmap arguments, because nmap holds `NET_RAW` and `--send-eth` sends frames below iptables. nmap's argv is a constant plus a validated target after `--` (`NMAP_ARGV`, a test pins it); keep it that way, and do not describe the guard as containing the scanners.
- Compose networks: `web` (frontend and API only), `data` (internal: API, Postgres, Redis, guard), `target` (internal: Juice Shop alone, only the guard joins it), `egress` (the guard's only route out; the demo overlay has none). Don't put a service on a network it has no reason to share; `scripts/check_network_paths.py` tries every path from inside each container (CI runs it). Every image in the compose files is pinned by digest (`test_image_pins.py`). Postgres and Redis require `POSTGRES_PASSWORD` and `REDIS_PASSWORD` from `.env` (Compose builds `DATABASE_URL`/`REDIS_URL` from them; the API and worker refuse placeholders and values under 32 characters). Don't put a password in a command line or an image.
- Trivy: CI gates **0 CRITICAL in every image Argus builds** (`scripts/trivy_gate.py`). Postgres, Redis, Juice Shop and Caddy are third-party images, scanned for information only. `postgres:15-alpine` carries one CRITICAL (CVE-2025-68121, the Go standard library in `gosu`) in a binary the container never runs: the compose file starts it as `user: postgres` and the entrypoint calls `gosu` only when it starts as root. Don't remove that `user:` line, and don't claim the third-party images are clean; the newer digest has the same CRITICAL and was not adopted (`SECURITY_AUDIT_2026-12-06.md`, "Image scans").
- Scores use only inputs a scanner produces: confidence is the scanner's reliability plus 0.10 for a library match, a vulnerability's score is its template severity, and a scan's combined risk is `engines/correlation.combined_risk_score` everywhere. Don't add a scoring input without the code that produces it.
- api and worker run as the image's unprivileged `argus` user with `cap_drop: [ALL]`. The worker adds back only `NET_RAW`, matching nmap's file capability; `NMAP_PRIVILEGED=1` makes nmap use it (without it nmap silently falls back to a connect scan). Don't add `no-new-privileges` to the worker: it blocks that file capability. Templates live in the image at `/opt/nuclei-templates` (no volume, so the pinned version is what runs).
- **Nuclei passive scope. Argus is designed to be passive. Every template Nuclei loads is checked against the written rule below (by what its requests send, not by its tags) and tracked in a manifest of template ID, content hash and status, so a new or changed template cannot be scanned until someone has looked at it. That is a review of templates, not a technical guarantee.** The rule: a template is excluded if its requests:
  - try to exploit;
  - bypass a control (logging in with any credentials, spoofed client-IP or Host headers, path tricks such as `..;/`, `%2e`, `///` or `;%0a`);
  - trick the server into reading or reaching something it shouldn't (file paths, other hosts, found secrets tried against third parties);
  - inject attack-shaped input;
  - change state on the target.

  Judge by what the template sends, not by its tags or by a list of payload types. Reading a page, file or endpoint in its normal form passes even when the response is sensitive (that is the finding).

  Databases and services that answer without a login (data stores, caches, brokers, container and cluster APIs):
  - **Passes:** proving the open access with status or version information only (Redis `INFO`, memcached `stats`, `SHOW STATUS`, Docker `/_ping` and `/version`, SAP `GetVersionInfo`).
  - **Fails:** reading what it stores: database or table names, logs, keys, records, files, camera images (`SHOW TABLES`, MongoDB `getLog`, etcd `/v2/keys/`, listing containers or indices).

  Web applications: fetching a fixed resource the server publishes at a URL (files such as .env or .git, pages, metrics, status endpoints) is observation and allowed. Sending a query or action that pulls records from the application's data store is reading stored contents and excluded, for example GraphQL queries listing users, WordPress AJAX actions returning records, and user-data APIs (Discourse, Zulip, GitLab GraphQL, SiYuan publish).

  Also passes:
  - querying third parties about the target, which is OSINT (for example the Microsoft tenant lookup);
  - CORS checks that only send a foreign `Origin` header;
  - GraphQL introspection, which reads the API's schema, not its data.

  The only list of exclusions is `EXCLUDE_TAGS` and `EXCLUDE_IDS` in `backend/app/scanners/nuclei.py`, each entry with a one-line reason. Add new exclusions there, nowhere else. `scripts/passive_scope_manifest.json` lists every selected template (ID, content hash, status `auto`, `reviewed` or `excluded`, reason); the static check fails on any difference between it and the templates in the image, so a templates update or a new template is reviewed before it is scanned. After any change to Nuclei, its flags or the templates version, run `scripts/check_passive_scope.py` in both modes and regenerate the manifest (CONTRIBUTING.md, "Reviewing templates").
- Findings store proof that something is exposed, never what was exposed. `processor.stored_raw_data()` is the only filter between scanner output and the database: it keeps Nuclei's template ID, info, matched URL, matcher name, timestamp and location fields, and drops nmap's script output. Don't store response or request bodies, extracted values or curl commands anywhere else. `scripts/strip_scanner_content.py` cleans rows saved before the filter.
- Published ports in `docker-compose.yml` bind to `127.0.0.1` only; Postgres, Redis and Juice Shop are not published. Wider exposure is opt-in via `docker-compose.override.yml.example`.

## 5. Commands

```bash
# Full stack (dev)
docker compose up --build -d
docker compose down

# Backend tests (pip install -r backend/requirements.txt, then -r backend/requirements-dev.txt, as two commands)
cd backend && pytest

# Backend, running outside Docker for iteration
cd backend && uvicorn app.main:app --reload

# Frontend with hot reload, in Docker (Vite dev server at 127.0.0.1:5173; contributors only)
docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build -d

# Frontend dev server outside Docker (proxies /api to localhost:8000 with this key)
cd frontend && API_KEY=<value from .env> npm run dev

# Frontend build
cd frontend && npm run build
```

If any of the above drift from what's actually in `package.json` / `Makefile` / CI config, trust those files over this list and update this section.

## 6. Known Constraints / Gotchas — do not "fix" without asking

- The bundled juice-shop container is the intended default authorized local scan target. Do not remove it or restrict scans from reaching it as part of any SSRF-hardening work — it must remain explicitly allowlisted.
- `argus-intelligence/*.json` is treated as reference data, not application logic — don't refactor its structure without checking every consumer in `engines/` and `intelligence/loader.py`.
- If mid-remediation on a known audit finding (auth, SSRF validation, CORS, exposed DB/Redis ports, dead scoring branches, polling/pagination), check `notes.md` before assuming it's unfixed — it may be in progress or partially done in a way not yet reflected in a stale comment or TODO.
- Do not silently change scanner output field names/shapes without checking `engines/reasoning.py` and `correlation.py` — they key off specific field names in `raw_data`, and a rename there breaks scoring silently.
- **A running container does not necessarily reflect the latest code or schema.** This has twice caused a real change to look "missing" when it was actually present and committed: once because Vite's file watcher doesn't reliably trigger HMR over this project's Windows bind mount (an edited frontend file kept serving stale content from a container that was never restarted; the default frontend is now a static build with no bind mount, so it only changes on a rebuild), and once because a pending Alembic migration was never applied to a long-running `api` container (migrations only run at container startup, via `start.sh`). Before any visual verification pass, and before reporting that a change didn't take effect, run `docker compose down && docker compose up --build -d` first — do not trust that an already-running container reflects what's currently on disk.

## 7. Current Focus

Actively being hardened, in this order: (1) authentication + SSRF target validation + CORS + exposed service ports + rate limiting + untracking `.env`, (2) turning the parallel independent scanner calls into a real sequential pipeline where subfinder's output feeds httpx/nmap/nuclei, and wiring the scanners to actually populate the fields the scoring engine already expects, (3) dead code and error-handling cleanup, (4) frontend env/timeout/pagination fixes, (5) test coverage for all of the above.

**Explicitly out of scope right now**: screenshots, JS extraction, secret detection, endpoint mining, takeover verification tooling, AI summarization, PDF export. Do not add these unless told to — the current goal is hardening and correctness of what exists, not scope expansion.

## 8. Session Memory Protocol (notes.md)

Maintain a file called `notes.md` at the project root as running memory across sessions. It is gitignored — treat it as local working memory, not project documentation (that's what this file is for).

**When to update it**: at the end of every session, before ending — even if the session was short or exploratory.

**What to capture**:
- Key decisions made this session and why
- Files changed, and a one-line reason for each
- Bugs found and/or fixed
- Open issues or half-finished work, stated plainly
- Any assumptions made that should be verified next time
- Next steps

**Format** — newest entry on top, dated, using this template per entry:

```markdown
## 2026-XX-XX — [short session title]

**Summary**: one or two sentences on what this session was about.

**Changes**:
- `path/to/file.py` — what changed, why

**Bugs found/fixed**:
- description → status

**Open items**:
- anything unresolved, stated plainly, not softened

**Assumptions to verify**:
- anything assumed but not confirmed

**Next steps**:
- what the next session should pick up
```

**Rules to keep it lean**:
- Do not restate the codebase structure or anything already covered in this CLAUDE.md — link back to the relevant section here instead of repeating it
- Do not duplicate detail that's already visible in git commit messages — summarize the "why," not the full diff
- When the file grows past roughly 10 entries, collapse the oldest entries into a single "Earlier sessions (summary)" block at the bottom, keeping only what's still relevant context, and delete the rest
- Newest entry always goes at the top, directly under the title, so the most recent session's context is the first thing read