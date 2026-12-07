# Security policy

Argus Sentinel is a reconnaissance tool: it runs scanners against targets you
choose, and it stores what they find. Please report weaknesses in Argus itself
(not in the targets you scan with it) privately.

## Reporting a vulnerability

Use GitHub's private reporting: **Security tab → Report a vulnerability** on
this repository (it was confirmed enabled on 2026-12-07; if the button is ever
missing, it has been switched off). If you cannot use it, open a public issue
that says only that you have a security report and asks for a private channel,
with no details, or message the owner, GitHub user `Ayaan1911`, through the
profile; a private channel will be agreed there. Please do not put anything
exploitable in a public issue. Include the version or commit, how to reproduce
it, and what an attacker gains.

You can expect an acknowledgement within a week and a fix or a written
assessment within 30 days. This is a single-maintainer project, so those are
best-effort targets, not guarantees.

## Supported versions

Only the latest commit on `main` is supported. There are no maintained
release branches.

## Scope

In scope: the API, the frontend and its nginx proxy, the Compose files, the
Dockerfiles, the CI workflow, and how scan results are stored and shown (for
example, anything that would put content taken from a target into a page or a
log, or let a scan reach an address it should not).

Out of scope: vulnerabilities in Juice Shop (it is deliberately vulnerable),
in the scanners themselves (report those to ProjectDiscovery and the Nmap
project), findings about targets you scanned, and the public demo's
deliberately open API (it has no accounts; see `DEMO_DEPLOYMENT.md` for its
limits).

## Running it safely

Read the warnings in the README before serving the frontend beyond this
machine: whoever can reach its port can use the whole app. Scan only systems
you own or are permitted to test.
