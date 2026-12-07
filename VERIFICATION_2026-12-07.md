# Independent verification of SECURITY_AUDIT_2026-12-06.md

Verified commit: `d3ede3ece6dc4769ee5d599c85dc3a06d487e2dd`, branch `audit/security-2026-12-06`. No tracked file was changed. I tried to disprove each claim and recorded anything I could not do as written instead of working around it.

Environment: Windows 11, Docker Desktop 29.9.2 (data on D:), Git Bash, fresh volumes. The Linux install was run in a Linux container on D:, not in WSL (see section 6). Scratch lived in `.cache/` under the workspace, outside the clone, and none of it is committed.

**Free space (C: / D:):**

| Point | C: | D: |
|---|---|---|
| First run: start | 2.99 GB | 24.70 GB |
| First run: stopped at the 1.5 GB floor | 1.49 GB | 24.71 GB |
| This run: start | 2.04 GB | 24.71 GB |
| This run: midpoint | 2.07 GB | 24.66 GB |
| This run: end, after cleanup | 2.07 GB | 24.69 GB |

C: was below the 3 GB limit at the start of this run. I stopped and reported it, and the owner replied "go ahead anyway". The floors were 1.0 GB on C: and 5 GB on D:. Neither was crossed (lowest reading 1.56 GB on C:).

**Skipped on the owner's instruction:** I did not search the git history by value for the owner's real keys. I did not read or touch `D:\Projects\Argus-Sentinel` or any `.env` outside the clone. The evidence for RH-4 is the gitleaks run plus pattern searches only. Everything below that mentions secret values refers to the generated `.env` of my own throw-away stacks, compared by hash and never printed.

## 1. Verdicts per audit entry (43 entries)

| ID | Verdict | Own evidence |
|---|---|---|
| AS-1 | confirmed fixed | `check_frontend_image.py` passes. I searched 5 images' layers for 4 secret values (plus base64 and upper-case forms) and found 0 hits. The key names appear only in the nginx entrypoint scripts and template, not in `/usr/share/nginx/html`. Chrome on self-hosted and demo: every XHR is same-origin and carries no key header, including the Rescan POST. The page text has no 64-hex string |
| AS-2 | confirmed fixed | About 190 inputs through `validate_scan_target` in the API container. Every blocked IPv4/IPv6 form (bare, bracketed, URL, v4-mapped, NAT64, 6to4, CGNAT, 192.0.0.0/24, metadata) was rejected. Decimal/octal/hex/short spellings were rejected as `invalid`. Names that resolve internally (`localtest.me`, `*.nip.io`) were rejected. Mixed A/AAAA record sets could not be tested without a controllable resolver |
| AS-3 | **fix incomplete** | The guard refuses every ordinary `connect()` I tried from the worker and still allows internet, Redis, Postgres and Juice Shop. `check_egress_guard.py` gave 45 ok/0 FAIL self-hosted and 43 ok/0 FAIL demo. CI run 47707163474 is green. **But** (a) nmap `--send-eth` bypasses iptables (N-1). (b) The claim "policy is DROP until the first load" is false: with a broken guard config the guard went unhealthy, and a worker force-started in its namespace reached the internet, Redis, Postgres and `api:8000` (N-11). The normal compose dependency path does hold the worker back |
| AS-4 | confirmed fixed | `SafeLink` allows only http/https. The schema pattern `^https?://[^\s/?#][^\s]*$` rejected 8 of 8 hostile links (`javascript:`, `data:`, `file:`, leading space, `//x`, relative) and accepted 2 good ones. The frontend has no `dangerouslySetInnerHTML`, `innerHTML` or `eval`. The frontend suite passes (50/50) |
| AS-5 | confirmed fixed | `/docs`, `/redoc`, `/openapi.json` and `/docs/oauth2-redirect` return 404 on the API. Demo `/api/docs` and `/api/v1/openapi.json` return 404 |
| AS-6 | confirmed fixed | `require_real_api_key()` refused both placeholders, 31 characters and empty, and accepted 32 characters. The stack refuses to start on placeholders (`DATABASE_URL has no password, a placeholder, or one shorter than 32 characters`) |
| AS-7 | confirmed fixed | The validator rejects `--script=http-title.example.com`, `-oX /tmp/x`, `-example.com` and `a..b.com`. The nmap argv is `[... "-oX","-","--",*hostnames]`. The live scan ran |
| AS-8 | confirmed fixed | `ScanRead` accepts stored targets (`localhost`, `169.254.169.254`, a dead name) with no DNS lookup, so old scans no longer 500 |
| AS-9 | **fix incomplete** | All 28 static files and SPA routes carry the 7 headers. nginx-generated responses carry none: 400, 301 `/api`, 413, 414, 502 and TRACE 405 (N-2). `/api/*` responses carry 4 of 7. Demo via Caddy adds HSTS and is fine |
| AS-10 | confirmed fixed (authenticated) | `POST /scans/` gives 429 on the 5th request. The default limit is 1200/min per key and 429s on every route group. Failed-auth throttling is accepted, as stated. The bucket is an attacker-chosen header (N-3) |
| AS-11 | confirmed fixed | No SQL statements or bound parameters in the logs of any of the 7 containers after a real scan. The `test_database_engines_log_no_sql…` test passes |
| AS-12 | confirmed fixed | `/health` returns `{"status":"ok"}` on the API and on the demo via Caddy |
| AS-13 | confirmed fixed | `GET /scans/not-a-uuid` returns 422 `validation_error` |
| AS-14 | confirmed fixed | `audience` is a Literal: 5 of 5 bad values rejected, the personas accepted |
| AS-15 | confirmed fixed | Code uses `defusedxml`. An entity document is rejected with `EntitiesForbidden` |
| AS-16 | **fix incomplete** | The documented checks pass with the audit's exact numbers. `--static`: 3,305 selected, 2,857 loaded, 208 flagged, 334 reviewed, 0 problems. Request-dump (4,349 captured requests, 4,587 of 4,597 planned sent, 13 matched): PASS. The 312 IDs and 17 tags have no typos or stale entries. A random sample of 45 loaded templates had 0 violations. **But** loaded templates still send requests that break the rule in `CLAUDE.md`/README ("Argus only observes"), and both checker modes pass them (N-9). The request-dump mode fails in the guarded worker as documented (N-10) |
| SC-1 | confirmed fixed | Pins are subfinder 2.17.0, httpx 1.13.0, nuclei 3.11.1, templates 10.5.4, nmap 7.993; the binaries report the same versions. Trivy 0.77.0 on the api/worker image: 0 CRITICAL, 104 HIGH, as claimed. The audit's mid-text frontend figures "0/34" and "0/20" are stale: the frontend images have 0 findings at every severity |
| SC-2 | confirmed fixed | Every download is checked with `sha256sum -c`. All pins match the publishers' own checksum or digest files. Base images in the Dockerfiles are digest-pinned. The build passed |
| SC-3 | **fix incomplete** | The lockfile is hashed and `pip-audit` finds nothing. But the build runs `pip install --upgrade setuptools` unpinned and unhashed before the hashed install (setuptools 84.2.1, wheel 0.46.3 in the image) (N-5) |
| SC-4 | confirmed fixed | 0 CRITICAL and 104 HIGH, as claimed (57 HIGH have a fix; mostly Go stdlib in the scanner binaries and Debian packages). `scripts/trivy_gate.py` agrees. 117 MEDIUM, 77 LOW, 14 UNKNOWN. The gate does not fail on HIGH, which the audit says |
| SC-5 | confirmed fixed | No pytest, httpx2, coverage or ruff in the image. Test-only packages are in `requirements-dev.txt` |
| SC-6 | confirmed fixed | The three actions are pinned to the real `v7` commit SHAs (checked against the GitHub tag API). `permissions: contents: read`, `persist-credentials: false`, Trivy pinned by digest |
| SC-7 | confirmed fixed (by side effect) | `frontend/Dockerfile` uses `npm ci`. `npm audit` (full and `--omit=dev`) found 0 vulnerabilities |
| DI-1 | confirmed fixed | Docker-owned TCP listeners are all on `127.0.0.1`. LAN addresses refuse 5173/8000/18081/3000/5432/6379. The 120 `0.0.0.0` UDP sockets owned by `com.docker.backend` are outbound NAT sockets, not covered by the audit |
| DI-2 | confirmed fixed | Matches the audit service by service. api: uid 10001, caps dropped, `no-new-privileges`, read-only root, source mounts ro, 1 GiB/256 pids. worker: uid 10001, drop ALL plus `NET_RAW` only, no `no-new-privileges` (the accepted trade-off), 3 GiB/2048 pids. frontend: uid 101, read-only, 128 MiB/64 pids. db and redis: non-root, caps dropped, read-only. juice-shop: uid 65532, writable root. egress-guard: root with `NET_ADMIN` only, 64 MiB/32 pids. Every service has memory and pid limits. "Source mounted read-only" holds. N-4 is outside what DI-2 claims |
| DI-3 | confirmed fixed (with N-4) | Juice Shop is alone on the internal `target` network. Redis and Postgres refuse without a password. The frontend can still reach Postgres and Redis on the flat default network (N-4) |
| DI-4 | confirmed fixed | Plain `uvicorn` without reload, and a static nginx frontend |
| DI-5 | confirmed fixed | The 4 Alembic migrations ran on a fresh database |
| DI-6 | confirmed fixed (documentation) | `config.py` documents `SECRET_KEY` as unused |
| RH-1 | confirmed still open | `main` has no branch protection. A ruleset "Protect main" exists with `enforcement: disabled` (rules: deletion, non-fast-forward, pull_request, required_status_checks) |
| RH-2 | confirmed still open (partly progressed) | Read-only `gh api`: Dependabot security updates, secret scanning and push protection are enabled; Dependabot alerts: 0. Code scanning is running, with 9 open alerts on `main` (6 HIGH `incomplete-url-substring-sanitization` in `tests/test_scanners.py`, 1 MEDIUM `bind-all-interfaces` in `conftest.py`, 2 MEDIUM `missing-workflow-permissions` in `ci.yml` on `main`; the branch already has the permissions). The audit still lists RH-2 as open |
| RH-3 | confirmed (file) / setting still off | `SECURITY.md` exists. Private vulnerability reporting is **disabled** (`gh api …/private-vulnerability-reporting` returns `enabled:false`), so the report route it describes does not work yet |
| RH-4 | confirmed (accepted risk) | gitleaks v8.30.1 over 142 commits: 0 leaks with `.gitleaksignore`, exactly 2 without (`conftest.py:34`, `test_hardening.py:72`; both excused). No hits by format or pattern. By-value search skipped by instruction |
| RH-5 | **fix incomplete** | Some counts were updated, but docs still contradict the code (section 3) |
| CL-1 | confirmed fixed | Severity comes from `info.severity`: 9/7/5/3/1 for critical to info, and a top-level `severity` is ignored |
| CL-2 | confirmed fixed | Stray modifier keys do not change the score (7.0 equals 7.0) |
| CL-3 | confirmed fixed | Confidence is reliability plus 0.10 for a library match: 0.9 unmatched, 1.0 matched |
| CL-4 | confirmed fixed | Search result types are `service`, `technology` and `vulnerability` over 45 results |
| CL-5 | confirmed fixed | `strip_ansi` turns coloured input into `red ok` |
| CL-6 | confirmed fixed | One `combined_risk_score`: 8.0 with 3 high gives 9.5, with 2 high gives 8.0, and it is capped at 10 |
| DH-1 | confirmed fixed (with N-12) | A real scan: 22 API responses, the whole `pg_dump --data-only` and the logs of 7 containers have no forbidden keys, HTTP messages, HTML, SQL, stack traces or secrets. The largest `raw_data` is 817 chars. A planted fake-secret fixture was removed by `strip_scanner_content.py --apply` from the DB and the API, and the script is idempotent. The stripped value still sat in Postgres WAL and heap files (N-12). The Raw Scanner Output panel did not expand in Chrome (UI part only partly seen) |
| unnumbered: library mismapping | confirmed fixed (code read) | `processor.py`/`intelligence.py` mapping read; the live scan's findings mapped sensibly. I did not re-run the audit's 3,183-template comparison |
| unnumbered: host-error skipping | confirmed fixed | `-nmhe` is in the live argv. The request-dump run sent 4,587 of 4,597 planned requests and matched 13, as the audit says |

**Counts per verdict (43 entries):** 36 confirmed fixed, 5 fix incomplete (AS-3, AS-9, AS-16, SC-3, RH-5), 2 confirmed still open as stated (RH-1, RH-2), 0 not checked. RH-3's file part is confirmed but its GitHub setting is off. DH-1 and DI-3 carry caveats (N-12, N-4).

Tests I ran:

- Frontend: 50 of 50 pass (vitest, 9 files).
- Backend: 329 passed, 97 skipped, 0 failed. The skipped tests need Docker/Postgres and **I did not run them**. The 14 failures from my first attempt came from my own dummy 1-character passwords, which the app rightly refuses, and vanished with 40-character ones.
- 12 behavioural checks of the fixes in section 1: all pass.
- CI for `d3ede3e`: run 47707163474 is green on all 4 jobs.

## 2. New findings

| # | Sev | Finding | Reproduce | Change |
|---|---|---|---|---|
| N-1 | MEDIUM (needs code execution in a scanner) | The egress guard is bypassed by Ethernet-level packets, because nmap holds `cap_net_raw+eip` | In the worker: `nmap -sS --send-eth -Pn -n -p 8000 <api container IP>` reports `open syn-ack`; `--send-ip` reports `filtered` | Drop NET_RAW and scan with `-sT`, make the guard a gateway (FORWARD chain), or add a `tc` egress filter on eth0 |
| N-9 | MEDIUM (scope) | Loaded Nuclei templates break the stated passive rule and pass both checker modes. Confirmed in the live dump: `aem-cached-pages` (`GET /dispatcher/invalidate.cache` with `CQ-Handle` flushes a cache, which is a state change), `bitbucket-auth-bypass` (`GET /admin%20/db`, a path trick), `ruijie-excu-shell` (`GET /EXCU_SHELL` with `Command1: show running-config` runs a CLI command), `linkerd-service-detect` and `linkerd-badrule-detect` (`l5d-dtab: /svc/* => /$/inet/interact.sh/443` points the server at an external host). `CVE-2025-46565` sends `/.env/.` only after a 403 (not sent to Juice Shop). Grey: `node-ecstatic-internal-path`, `CVE-2018-10245`, `shiro-detect`. Reviewed and passed by the author for debatable reasons: `CVE-2025-62126`, `CVE-2024-48455`, `CVE-2026-33032`, `CVE-2026-82456`. The checker has no rule for `%20`, `/.`, state-changing GETs, command-bearing headers or `l5d-dtab` | `check_passive_scope.py` (both modes) against the loaded set; compare `/tmp/dump.jsonl` with the templates | Add those IDs to `EXCLUDE_IDS` with a reason and extend the checker's patterns, or reword "only observes" |
| N-10 | LOW (process) | The documented request-dump check (`docker compose run --rm worker python /scripts/check_passive_scope.py`, as in CONTRIBUTING/README) exits 1 because the guard blocks the loopback logging proxy ("all proxies are dead… 127.0.0.1:8899 refused"). The audit's request-dump numbers predate the guard. I reproduced them with the unmodified script in a throw-away container from the same image on the `target` network, and the numbers match | Run the documented command | Run the check in an unguarded one-off container and document it, or allow the proxy address |
| N-11 | LOW | The guard's "policy is DROP until the first load" is false. `egress-guard.sh` sets DROP only inside the ruleset it loads. A guard that cannot load (for example a `nosuchhost` in `EGRESS_ALLOW`) goes unhealthy after 30 tries, and a worker started with `--no-deps` or `docker start` in its namespace has full network, including `api:8000`, Redis and Postgres. The "cannot resolve" log line is swallowed because `log()` writes to stdout inside `$(ruleset 4)` | A broken-config override (`.cache/scratch/brk.yml`), then `docker start` the worker. Restored afterwards | Set `iptables -P OUTPUT DROP` (and IPv6) before the first load. Log to stderr |
| N-12 | LOW | Content removed by `strip_scanner_content.py --apply` stays on disk in the Postgres WAL (`pg_wal/…0001`) and in heap/TOAST files (`base/16384/…`) after a plain VACUUM and CHECKPOINT. Backups still hold it. README and the script do not say so | Planted a fake-secret fixture row, ran the script, then searched the data directory | Document VACUUM FULL, WAL rotation and purging old backups |
| N-2 | LOW | nginx-generated error and redirect responses have no security headers. `301 /api` redirects to the container port and reflects `Host` (`Location: http://evil.example:8080/api/`) | `curl -D- -X POST --data-binary @70k http://127.0.0.1:5173/api/v1/scans/`; stop the api and request `/api/x`; `curl -D- -H 'Host: x' http://127.0.0.1:5173/api` | `add_header … always` at `server` level, `absolute_redirect off;` |
| N-3 | LOW | The rate-limit bucket is the attacker-chosen `X-API-Key` header, and the default limit runs before auth. Through the UI proxy every browser shares one key, so "5 per minute per client" is really global | 1250 × `GET /health` with a fresh key each give 200; with one fixed value, 429 at request 1201 | Key unauthenticated requests by client address, run auth first |
| N-4 | MEDIUM-LOW | The frontend (and db/redis) can open TCP to Postgres, Redis and `api:8000` on the flat default network | From the frontend container: `nc -z db 5432`, `nc -z redis 6379` both OPEN | Split `default` into frontend↔api and api/worker↔db/redis |
| N-5 | LOW | Unpinned `pip install --upgrade setuptools` (the SC-3 gap). The api and worker build as two separate images with different IDs | Build log | Pin and hash it, build once and tag twice |
| N-6 | LOW | A non-ASCII `X-API-Key` gives HTTP 500 on all 18 routes (`secrets.compare_digest` raises `TypeError` on a non-ASCII `str`), with one logged stack trace per request and no valid key needed | Send header bytes `b'caf\xe9'` to any `/api/v1` route | Compare `.encode()` bytes in `verify_api_key` |
| N-7 | INFO | api, worker and egress-guard ignore SIGTERM (exit 137 after 10 s). A missing static asset (`/assets/x.js`) returns 200 `text/html`. The UI shows `Port 3000/tcp: ppp` (nmap's guess). The demo overlay hard-codes subnet `172.31.245.0/24`, so two demo stacks collide. The default `--peers` of `check_egress_guard.py` fails for the demo. Nuclei and httpx send a spoofed Chrome `User-Agent` and no doc mentions it. The worker log prints the full nuclei argv each scan | Observed | `init: true`; `try_files` only for non-asset paths; document |
| N-8 | INFO (code read) | `create_scan` checks for an in-flight scan and then inserts with no unique constraint. `blocked_address` runs a blocking `getaddrinfo` inside a validator on the event loop. `run_subprocess` buffers stdout with no cap | `routers/scans.py`, `scanners/utils.py` | Partial unique index, resolve in a thread, cap output |
| N-13 | INFO | `postgres:15-alpine`, `redis:7-alpine` and `bkimminich/juice-shop` (effectively `latest`) in `docker-compose.yml` are tag-only, and Dependabot has no compose ecosystem. Trivy's secret scanner reports 46 hits in the worker image, all in `/opt/nuclei-templates` payload helpers (22 private keys, 21 sample JWTs, 2 Symfony secrets, 1 GCP service-account sample). The template that uses the keys (`CVE-2023-34039`) is not loaded, and the gate does not check secrets | `trivy image --scanners secret` | Digest-pin the images, add the compose ecosystem, ignore that path on purpose |
| N-14 | INFO | Documentation and audit numbers disagree with each other. The README says 143 backend / 24 frontend tests passed on 2026-11-21. `INTERVIEW_NOTES.md` says 143 and 22. `METRICS.md` says 143/22 and 25. CONTRIBUTING says 404 backend and 50 frontend. Actual: 426 backend tests collected and 50 frontend pass. The audit has gitleaks "105/129/138" commits against 142 scanned, and mid-text frontend Trivy "0/34" and "0/20" against 0 at any severity. The audit says "41 fixed" but its own table has 2 open and 1 accepted | `pytest --co`, `npm test` | Update the numbers |

## 3. Documentation claims not confirmed (step 16)

- README, "Argus only observes … every request is checked": contradicted by N-9.
- README, "closes the DNS-rebinding gap … refused at the network": contradicted by N-1 (nmap `--send-eth`) and N-11.
- README, "5 requests/minute per client": the bucket is the header value, and one shared key through the UI (N-3).
- README test counts (143/24) and the matching lines in `INTERVIEW_NOTES.md` and `METRICS.md`: stale (N-14). `BASELINE.md` and `METRICS.md` are dated records of another branch.
- `SECURITY.md` points to GitHub private reporting, which is disabled (RH-3).
- CONTRIBUTING's passive-scope command (N-10) does not work with the guard.
- Landing page copy and data: no false claim found ("example samples from completed scans", "45" library entries is true).
- Not read: `ARGUS_SENTINEL.md`, `DEMO_DEPLOYMENT.md`, `argus-intelligence/SCHEMA.md`. I did not rerun `scripts/check_demo_compose.py` (an earlier run raised a JSONDecodeError with `DEMO_DOMAIN` unset).
- Code review (step 15): all `scanners/*`, `engines/*`, `routers/*`, `schemas`, `models`, `intelligence/loader.py`, `egress-guard.sh`, compose files, the workflows and the strip/dedup scripts were read. `tasks/scan_tasks.py` was read only through its tests and behaviour. The findings from this are N-6 to N-8.

## 4. Scanner scope

Both modes were run (`--static`, and the request-dump). Demo mode does not change the nuclei argv (`DEMO_MODE` is never read in `nuclei.py`), so one dump covers both. Details are under AS-16, N-9 and N-10. The 31 non-HTTP loaded templates are handshake or status probes only.

## 5. Dependencies and images

- Trivy 0.77.0: api and worker image 0 CRITICAL / 104 HIGH / 117 MEDIUM / 77 LOW / 14 UNKNOWN. frontend, frontend-demo and egress-guard: 0 findings.
- pip-audit 2.10.1 on the lockfile (`--require-hashes`) and on the image's `pip freeze` (55 packages): no known vulnerabilities. pip 24.0 in the image has 5 MEDIUM and 1 LOW CVEs, none HIGH.
- npm audit: 0 vulnerabilities.

## 6. Install-from-scratch notes

- **Windows (Docker Desktop, Git Bash):** the README steps worked unchanged: `bash scripts/setup.sh`, then `docker compose up --build -d`. A real Juice Shop scan through the frontend proxy gave 15 findings with all four stages `success`. Not stated in the README: it needs `bash` on Windows; ports 5173/8000 must be free; `setup.sh` prints the full API key.
- **Linux:** the WSL distros are on C:, which the keep-off-C: rule forbids, so I did not use WSL. Instead I extracted `git archive HEAD` into a Docker volume on D: (real Linux file modes: `backend/start.sh` is 0755; the other scripts are 0644 but are copied into images or run via `bash`). From a `docker:cli` container I ran `bash scripts/setup.sh` and `docker compose up --build -d --wait`. All 7 services became healthy in 56 s. A Juice Shop scan completed with the same result: 15 findings (1 medium, 1 low, 13 informational), 4 stages `success`. This is a Linux container host, not a native Linux machine with GNU userland and its own Docker. It does not cover a distribution's own `sed`/`openssl`.
- I ran the Linux stack on the same ports as the first, so the owner's other containers had to be stopped for a time (below).

## 7. Cleanup and restart

- Removed everything I created: stacks `argus-verify`, `argus-verify-demo` and `argus-linux`, their volumes and networks, the 4 `argus-verify-*` images, the 3 `argus-linux-*` images, the `argus-linux-src` volume, the `docker:cli` image, the Trivy DB and image copies, the venv and the npm/pip caches. None of the owner's images or volumes were pruned. No `docker system prune`.
- I stopped `argus-sentinel-*` (7 containers) and `eidolon-dev-frontend-1`, because they held ports I needed. I restarted exactly those 8.
- **Final check of the owner's stack:**
  - The frontend answers on `127.0.0.1:15173`: `/` gives 200 `text/html`, and `/api/v1/scans/?limit=1` through its nginx proxy gives 200 JSON.
  - `/health` through the frontend gives 200 `text/html`, but that is the SPA fallback, not the API. The proxy forwards only `/api/`, and `/api/health` gives 404. I did not count it as a health check.
  - The API's own `/health` on `127.0.0.1:18000` gives `{"status":"ok"}`.
  - db, redis, egress-guard and frontend report healthy; api, worker and juice-shop have no healthcheck and show Up.
  - `eidolon-dev-frontend-1` is up and healthy on 5173. `eidolon-dev-backend-1` and `eidolon-dev-db-1` were already exited about 19 h earlier; I did not stop them and did not start them.
  - `argus-demo-check-*` and `sales-lead-n8n` were not touched.
- Earlier in the session one of my steps briefly collided with 5173 (held by `eidolon-dev-frontend-1`), and a POST through :5173 hit the Vite dev server instead of my nginx. I discarded that result and redid the check against my own container.
