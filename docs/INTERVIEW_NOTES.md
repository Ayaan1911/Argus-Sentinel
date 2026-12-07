# Argus Sentinel interview notes

Use these notes to explain the code that exists today. The [architecture diagram](../README.md#architecture-and-scan-flow) shows the service and data flow; [measured metrics](METRICS.md) records how the numbers below were obtained.

## Thirty-second explanation

Argus Sentinel is a self-hosted reconnaissance tool for targets you are authorized to test. A React frontend sends a target to FastAPI. The API validates it, saves a pending scan in PostgreSQL, and puts a job on Redis. A Celery worker runs Subfinder, httpx, Nmap, and Nuclei in order. It converts their output into findings, calculates explainable risk and confidence scores from a JSON intelligence library, applies correlation rules, and saves the results. The frontend displays the scan, its per-tool outcome, and changes from an earlier completed scan. This is deterministic scoring, not a language model.

## Why the pipeline is sequential

1. Subfinder proposes names beneath the submitted domain. The worker discards names outside that domain.
2. httpx probes the submitted root and discovered names that pass the scope check. Only discovered names that httpx confirms live proceed. The submitted root remains in scope even if httpx cannot confirm it.
3. Nmap checks the root and those live discovered hosts for ports and services. Nuclei checks the same hosts, using a live URL with its observed port when httpx found one.
4. At each active handoff, the worker checks scope and resolves destinations again. The scanners disable redirects where applicable. A failed scanner stage makes the overall scan `failed`, while partial findings remain available.

This order avoids sending every unverified passive discovery to the active scanners. It also lets a scan be explained as a progression from candidate names to observed live services. The four tools are still independent processes; a reported finding is evidence to investigate, not proof that a target is exploitable. See `backend/app/tasks/scan_tasks.py` and `backend/app/scanners/`.

## How the scores work

- `FindingProcessor` matches scanner data to the 45 JSON intelligence entries where possible. The reasoning engine starts with a base score for the finding type and adds named, evidence-based modifiers. The stored `reasoning_breakdown` explains the arithmetic; risk scores are capped at 10.
- The confidence engine separately estimates how certain a finding is from just two inputs: the scanner's reliability (nmap 0.95, nuclei 0.90, httpx 0.85, subfinder 0.80) and a 0.10 bonus when the finding matched an intelligence-library entry. High confidence does not mean high severity.
- The correlation engine inspects the scan's findings together. Six named rules can amplify a finding when relevant signals occur together; `multiple_high_severity` affects the combined scan risk instead of an individual finding. A rule need not fire on every scan. The same finding data and library rules produce the same scores.
- Audience guidance changes the explanation and suggested actions, not the scanner evidence. There is no model call, generated exploit, or automatic vulnerability verification.

After correlation, the saved severity and business-impact summary follow the final score, so badges, filters, and dashboard counts use the same risk level. A data migration recalculates these fields for existing findings. See `backend/app/scanners/processor.py`, `backend/app/engines/`, and `backend/app/tasks/scan_tasks.py`.

## How two scans are compared

Each scan creates new finding IDs, so the diff engine cannot match rows by UUID. New port findings match by scanned address, port, and protocol; older port rows without an address and other finding types match by lowercased type and exact title. Duplicate keys pair by position. Matched findings are compared by title, final risk score, severity, and confidence. Unpaired current findings are **new**; unpaired previous findings are **resolved**; paired findings are **changed** or **unchanged**. The API only compares completed scans of the same normalized target. `force_rescan=true` creates a fresh run when a recent completed result would otherwise be reused.

This remains a heuristic for non-port findings and historical port rows: a renamed scanner title can appear as new plus resolved. Current Nmap findings carry an address, port, and protocol, so two hosts with the same port title are distinct. Correlation uses each persisted finding ID to avoid applying a rule to another host with the same title. See `backend/app/engines/diff.py` and `backend/app/routers/scans.py`.

## Security decisions and their limits

- The API checks `X-API-Key` on scan and finding routes with constant-time comparison. The browser never holds the key: the frontend server proxies same-origin `/api` requests and adds it server-side, and all published ports are bound to `127.0.0.1`. Whoever can reach the frontend port can therefore use the app; there are no user accounts or per-user scan permissions.
- Normal target validation normalizes names, resolves addresses, and rejects private, loopback, link-local, reserved, multicast, and unspecified destinations. The bundled `juice-shop` hostname is a deliberate internal exception. The worker checks root and discovered names before active scanning and rejects out-of-scope results. DNS can still change after a check and before a scanner connects, so a public host needs outbound network restrictions as well.
- Scan creation is rate-limited to 5/minute normally and 3/minute in demo mode, with a Redis daily demo scan ceiling. Demo mode requires no key at all, because any key on a public page would be public. The demo Compose stack puts Caddy in front of the API and trusts forwarded addresses only from its fixed internal address; per-visitor behavior still needs verification on the actual public host.
- Demo mode permits only bundled `juice-shop`, isolates the worker from outbound internet, hides ordinary scan records, blocks deletion, and prunes demo records after about 24 hours. All demo visitors can still read each other's demo scans. Keep private targets and sensitive findings out of the demo.

## Hardening completed since the original review

1. Port findings now carry host addresses through parsing, correlation, and diffing (audit finding 6); legacy rows without an address retain best-effort title matching.
2. Stored severity and business impact follow the final correlated score, including a historical backfill (finding 7).
3. Findings and scan history load in pages, while dashboard and summary counts use SQL aggregates (finding 8).
4. The public demo worker is isolated from outbound internet and scans only Juice Shop. The local proxy, ports, and rate limit were checked. Frontend advisories were cleared and a known legacy database upgrade was rehearsed. An unknown production schema or public host still needs its own verification.

## Evidence and honest scope

The 2026-11-21 checkout passed its backend and frontend suites (82% backend statement coverage then) with zero npm advisories; CI holds the current results. The earlier 132.79-second median across three local Juice Shop scans remains a historical measurement, not a guarantee for other targets or hosts. Fresh demo scans produced a visible UI diff of 1 new, 13 resolved, 0 changed, and 2 unchanged findings. Some correlation rules were exercised in pipeline tests because Juice Shop does not naturally trigger them. The project does not include screenshot capture, JavaScript extraction, secret detection, endpoint mining, takeover verification, LLM summaries, or PDF export.
