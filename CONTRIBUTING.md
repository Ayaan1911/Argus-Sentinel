# Contributing to Argus Sentinel

Thanks for considering a contribution. This covers the project as a whole; if you specifically want to add a new entry to the intelligence library (services/technologies/vulnerabilities JSON), skip ahead to [Intelligence Library Contributions](#intelligence-library-contributions) below — that's a self-contained, no-Python/React-required path with its own guide.

## Getting a Local Dev Environment Running

```bash
git clone https://github.com/Ayaan1911/Argus-Sentinel
cd Argus-Sentinel
bash scripts/setup.sh
docker compose up --build -d
```

That's it — `scripts/setup.sh` creates `.env` from `.env.example` with a randomly generated `API_KEY`, `SECRET_KEY`, `POSTGRES_PASSWORD` and `REDIS_PASSWORD`, so there's nothing left to manually edit for local dev. It won't touch `.env` if it already exists (safe to re-run). Never put the key in a `VITE_*` variable: the frontend server adds it server-side, and refuses to start if `VITE_API_KEY` is set. Requires Docker and the Compose plugin (`docker compose version` to confirm you have both) — that's the one real prerequisite this doesn't install for you.

Once it's up (both ports are bound to `127.0.0.1`; Juice Shop, Postgres and Redis are not published, see `docker-compose.override.yml.example` to change that):

| Service | URL |
|---|---|
| Frontend | http://localhost:5173 |
| API docs | http://localhost:8000/docs (set `API_DOCS_ENABLED=true` in `.env`; off by default) |

Verify the full pipeline works with a real scan:

```bash
curl -X POST http://localhost:8000/api/v1/scans/ \
  -H "X-API-Key: $(grep '^API_KEY=' .env | cut -d= -f2-)" \
  -H "Content-Type: application/json" \
  -d '{"target": "juice-shop"}'
```

**Frontend with hot reload.** The default stack serves the built UI, so UI edits need `docker compose up --build -d`. For live reload use the development setup, `docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build -d` (Vite dev server at the same `http://localhost:5173`; its proxy adds the API key from `API_KEY`). It is for contributors only: it runs as root and serves unminified source. On Windows bind mounts the file watcher can miss edits; restart the `frontend` container if the page looks stale.

If you want to iterate on the backend outside Docker (faster reload than rebuilding the container), or need any other command — `docker compose down`, running the frontend dev server standalone, etc. — see the Commands section in [CLAUDE.md](CLAUDE.md#5-commands), which is kept as the single source of truth for these so they don't drift out of sync across multiple docs files.

## Running Tests

```bash
cd backend && pytest        # needs Docker for the Postgres-backed tests
cd frontend && npm test     # vitest
```

The backend suite includes pure-Python unit tests (scoring engines, scanner argv/output-parsing, the intelligence-library schema validator) that need nothing beyond `pip install -r requirements.txt` and then `pip install -r requirements-dev.txt` (runtime dependencies are pinned with hashes in `requirements.txt`, generated from `requirements.in`; test tools live only in `requirements-dev.txt` and are not in the images), plus a real Postgres-backed integration suite (`test_routes.py`, `test_scan_tasks.py`) that spins up a throwaway Postgres container via Docker itself — so **Docker needs to be running and reachable** for the full suite to pass, not just for `docker compose up`. Those specific tests skip automatically (rather than failing) if Docker isn't reachable — for example, if you run `pytest` from inside the `api` container itself, which has no Docker-in-Docker access. Run it on your host, with Docker running, to get the full suite rather than a partial one.

The throwaway Postgres those tests start runs the image of the `db` service in `docker-compose.yml`, digest and all (`postgres_test_image()` in `backend/tests/conftest.py` reads it from there), so there is one reference, and Dependabot's `docker-compose` entry updates the stack and the tests together. The fixture waits for a real login from the host (not `pg_isready` inside the container, which can pass against the image's temporary startup server) and fails with the container's log tail if none succeeds within 90 seconds. `scripts/check_frontend_image.py`'s stub upstream image is pinned to the same digest as `backend/Dockerfile`'s Python base; when Dependabot bumps the Dockerfile, update that default too (`test_image_pins.py` fails until you do).

## Intelligence Library Contributions

Adding a new service/technology/vulnerability entry to `argus-intelligence/` is the best first contribution if you don't want to touch Python or React — vulnerability entries in particular are matched by data inside the JSON file itself (`nuclei_tags`/`title_keywords`), not by any code change.

Full guide, field reference, and a worked example: [argus-intelligence/CONTRIBUTING.md](argus-intelligence/CONTRIBUTING.md) (field-by-field schema: [argus-intelligence/SCHEMA.md](argus-intelligence/SCHEMA.md)).

Before opening a PR that touches `argus-intelligence/`, always run:

```bash
python scripts/validate_intelligence.py
```

This is also wired into the backend test suite (`test_intelligence_schema.py`) — a malformed entry fails `pytest` too, not just this standalone check — but running it directly gives you a faster feedback loop while you're actually editing a JSON file, since it doesn't need Docker/Postgres.

## Nuclei Changes: Passive-Scope Check (required)

Argus is designed to be passive: Nuclei must never send a request that tries to exploit, bypass a control, make the server read or reach something it shouldn't, inject attack-shaped input, change state, or read what a database or service stores (proving it answers without a login, with status or version information, is fine). The rule is in [CLAUDE.md](CLAUDE.md#4-conventions); the excluded tags and template IDs, each with its reason, are `EXCLUDE_TAGS` and `EXCLUDE_IDS` in `backend/app/scanners/nuclei.py`.

**After any change to the Nuclei version, the templates version, or the Nuclei flags, tags or exclusions**, rebuild and run both modes of the check:

```bash
docker compose build worker
docker compose run --rm worker python /scripts/check_passive_scope.py --static
docker compose -f docker-compose.passive-scope.yml run --rm nuclei
```

Include both outputs in the PR. Each mode exits non-zero on a problem. The request dump is a Compose project of its own (`docker-compose.passive-scope.yml`): Nuclei and Juice Shop only, on a network with no route out, no database, no `.env`, and no egress guard (the guard would refuse the logging proxy on loopback, which is what the check needs). It works the same on a laptop and in CI.

- **`--static`** reads the YAML of every template the production flags select and flags red-flag features:
  - any method other than GET, HEAD or OPTIONS, and cache PURGE;
  - credential or password fields, and login or registration flows (HTTP, TCP and JavaScript);
  - `payloads`, `fuzzing` and `attack` blocks, and payload values that look like injection, traversal or filter bypasses;
  - spoofed headers (`X-Forwarded-For: 127.0.0.1`, `Host: localhost`, URL and method overrides);
  - requests to any host other than the target;
  - intrusive-like tags, misspellings included (`instrusive`).

  Every flagged template that still loads must be listed in `scripts/passive_scope_reviewed.json` with the flags it was reviewed for and why it passes. The check fails on a flagged template that is neither excluded nor reviewed, on a reviewed template that gains a new flag, and on a stale entry. It covers every protocol, network and JavaScript templates included. The static rules also flag any percent-encoded or dot-segment path, any header beyond the ordinary ones, and a body on a read.
  - **The manifest** (`scripts/passive_scope_manifest.json`) lists every template the production flags select: its ID, the SHA-256 of its content, its status (`auto`: no red flag, a plain read; `reviewed`: flagged and passed with the reason from `passive_scope_reviewed.json`; `excluded`: not loaded, with the reason from `nuclei.py`) and, if reviewed or excluded, why. `--static` fails on any difference between the manifest and the templates in the image: a template added, removed or changed, or a status that moved.
- **The default request-dump mode** runs Nuclei with the production flags against Juice Shop through a logging proxy. It checks every request for:
  - SQL, script or command injection;
  - path traversal (`../`, `..;/`, `/%20../` and other forms);
  - cloud-metadata hosts, filter-bypass URLs and spoofed client-IP headers;
  - credentials, state-changing methods, and requests to other hosts.

  It fails on any hit that isn't on its short, reasoned `ALLOWLIST`. It covers HTTP only.

A flagged template or a hit means one of two things:
- The template fails the rule: exclude it in `nuclei.py` with a one-line reason.
- It doesn't break the rule: review or allowlist it, and write down why.

### Reviewing templates (the manifest workflow)

When the templates version or an exclusion changes, `--static` lists the drift: new templates, changed ones, and status changes. For each:

1. Read the template, as the request it sends, not its tags or name. Apply the rule in CLAUDE.md. A template that looks harmless by name has failed before (`aem-cached-pages` sends headers that make a dispatcher flush its cache, `bitbucket-auth-bypass` uses a trailing-space path to get past authentication, `ruijie-excu-shell` sends a CLI command in a header, and the Linkerd templates send a routing rule in `l5d-dtab`; all five passed both checker modes before the rules were tightened).
2. Fails the rule: add its ID to `EXCLUDE_IDS` in `nuclei.py` with a one-line reason.
3. Passes but is flagged: add it to `scripts/passive_scope_reviewed.json` with the flags and the reason it passes.
4. Regenerate the manifest, with the scripts directory writable and the current backend code, and read the diff of `scripts/passive_scope_manifest.json` before committing it:

   ```bash
   docker compose build worker
   docker compose run --rm -v "$PWD/scripts:/scripts" worker python /scripts/check_passive_scope.py --static --write-manifest
   git diff --stat scripts/passive_scope_manifest.json
   ```
5. Run the static check and the request dump again; CI fails on any drift, so an unreviewed template cannot reach a scan.

## Code Conventions

The conventions actually enforced in this codebase — subprocess calls always use `create_subprocess_exec()` with an argv list, never a shell string; every target string passes through `normalize_target()`; scanner error handling distinguishes binary-not-found/timeout/non-zero-exit/malformed-output rather than one generic catch-all — are documented in [CLAUDE.md's Conventions section](CLAUDE.md#4-conventions), which is the single source of truth for them. Read that before touching any scanner wrapper code so you're not restating (or accidentally contradicting) it here.

## Pull Request Expectations

- **Tests included.** A behavior change without a test covering it will get asked for one. See "Running Tests" above for how to actually run the suite before you open the PR, not after.
- **A clear PR description**, written the way this project's own `notes.md` session entries are (see [CLAUDE.md's Session Memory Protocol](CLAUDE.md#8-session-memory-protocol-notesmd) for the format, if you want a concrete example of the level of detail expected) — what changed, why, and anything you noticed but deliberately didn't fix. "Fixed a bug" with no further explanation isn't enough to review confidently.
- **Don't touch unrelated files.** If you notice something unrelated that seems wrong while you're in there, mention it in the PR description or open a separate issue — don't fold an unrelated fix into the same diff. Reviewing "add feature X" is a lot harder when it's tangled with "also reformatted file Y."
- **Small, focused PRs** over one PR doing several unrelated things. A new intelligence-library entry and a scanner bugfix are two PRs, not one.

## Project Scope

Argus Sentinel is a tool for **external-target web reconnaissance and risk-scoring** — subfinder/httpx/nmap/nuclei against a domain or IP you're authorized to test, turned into risk-scored, explained findings. That's the whole shape of the project, and it draws some boundaries worth knowing before you propose a feature:

**In scope**: anything that makes the recon pipeline more accurate, the scoring more correct, the intelligence library more complete, or the findings more explainable/actionable for the audience personas this project already serves (student, developer, bug bounty hunter, pentester, security team).

**Explicitly out of scope right now** (see [CLAUDE.md's Project Overview](CLAUDE.md#1-project-overview) for the canonical list): screenshots/gowitness, JS file extraction, secret detection, endpoint mining, subdomain takeover *verification* (as opposed to the takeover *candidate flagging* subfinder already does), AI/LLM-based summarization, PDF export. These were part of an earlier, different project direction and won't be accepted without an explicit decision to bring them back in — don't assume a PR adding one of these will be merged just because it's well-built.

**Out of scope by design, not just by current priority**: this is a tool for reconnaissance against *infrastructure* (domains, IPs, exposed services) that you're authorized to test — not a tool for gathering information about *people* (OSINT-on-individuals, social engineering / phishing-content generation, deception or impersonation tooling of any kind). If a proposed feature's target is a person rather than a system, it doesn't fit this project regardless of how well it's implemented.

When genuinely unsure whether something fits, open an issue describing the idea before investing time in a PR.
