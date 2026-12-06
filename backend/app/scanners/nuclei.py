import json
import logging

from app.scanners.utils import normalize_target, run_subprocess

logger = logging.getLogger(__name__)

# Argus stays non-intrusive: "-tags" loads any template carrying ANY listed
# tag, which on 2026-12-06 pulled in 93 attack-payload templates (e.g.
# sitemap-sql-injection sends SLEEP() payloads). These tags mark templates
# that inject payloads, plant callbacks or write to the target; "-etags" wins
# over "-tags". Checked with `nuclei -tl` (v3.3.9): 3302 -> 3195 templates,
# none of them carrying a tag from this list.
EXCLUDE_TAGS = ",".join([
    "intrusive", "sqli", "xss", "ssrf", "rce", "lfi", "oast", "redirect",
    "traversal", "injection", "poisoning", "fileupload", "file-upload", "upload",
    # Found by dumping real requests (-debug-req): local-file-read probes and
    # cloud-metadata open-proxy checks that the tags above don't cover.
    "lfr", "metadata",
])

# Attack-shaped by behavior although their tags miss it (seen in the same
# request dump): file reads via ../ paths and two one-request canaries
# (waf-detect sends <script>alert(1)</script>, honeypot-detect sends
# ../etc/passwd + updatexml()).
EXCLUDE_IDS = ",".join([
    "CVE-2021-26294", "ecology-info-leak", "web-config", "prometheus-log",
    "waf-detect", "honeypot-detect",
])

# Complete runs took up to ~450 s (scanme.nmap.org, 2026-12-06), so 900 s
# gives 2x headroom while keeping the stage bounded.
TIMEOUT_SECONDS = 900


def _final_stats(stderr: str) -> dict | None:
    """Last `-stats -sj` JSON line nuclei wrote to stderr (its end-of-run totals)."""
    for line in reversed(stderr.splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                return json.loads(line)
            except json.JSONDecodeError:
                continue
    return None


# Share of planned requests a complete run sends. Measured 2026-12-06:
# complete runs sent 96.3% (Juice Shop, 5511/5720) and 96.8% (scanme, 5539/5720),
# because some templates stop after a first non-match. Runs where nuclei
# skipped the host sent 4.8-27%.
# ponytail: ratio heuristic. If a nuclei upgrade reports skips directly, use that.
COMPLETE_RUN_MIN_RATIO = 0.9


def _early_exit_status(stats: dict | None, found: int) -> dict | None:
    """nuclei exits 0 after dropping a host from its scan, and says so only
    with -v. -nmhe should stop that from happening; this is the safety net in
    case a run still ends with most planned requests unsent."""
    try:
        sent, planned = int(stats["requests"]), int(stats["total"])
    except (TypeError, KeyError, ValueError):
        return None
    if planned <= 0 or sent / planned >= COMPLETE_RUN_MIN_RATIO:
        return None
    return {
        "status": "success",
        "stopped_early": True,
        "detail": (f"{found} found (stopped early: host error limit reached — nuclei marked the "
                   f"host unresponsive and sent only {sent} of {planned} planned requests)"),
    }


async def run(targets: list[str]) -> tuple[list[dict], dict]:
    # A target already carrying a scheme is a confirmed-live URL (with the
    # real port) handed down from httpx — keep it as-is rather than
    # normalizing it back down to a bare hostname and losing that port.
    targets = [t if "://" in t else normalize_target(t) for t in targets]
    logger.info(f"Starting nuclei scan for {len(targets)} target(s)")

    command = ["/usr/local/bin/nuclei"]
    for t in targets:
        command += ["-u", t]
    command += [
        "-jsonl", "-silent",
        "-severity", "info,low,medium,high,critical",
        "-tags", "exposure,misconfig,tech",
        "-etags", EXCLUDE_TAGS,
        "-eid", EXCLUDE_IDS,
        "-t", "/root/nuclei-templates",
        # Anti-bot: spoof a real browser so WAF/CDN fingerprinting doesn't block us
        "-H", "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
        # Rate-limit to 50 req/s — avoids 429s from rate-limited targets like github.com
        "-rl", "50",
        # Retry failed requests twice (handles transient 429/reset)
        "-retries", "2",
        # 15s per-template connection timeout (up from 10s default)
        "-timeout", "15",
        # Skip interactsh — no external callbacks, cleaner and faster
        "-no-interactsh",
        "-dr",  # templates cannot redirect the worker outside the validated scope
        # Skip update check at runtime
        "-duc",
        # No host skipping. v3.3.9 drops the whole target on the first
        # "connection refused" to ANY port of the host (e.g. a template probing
        # :8081 ends the :3000 scan), whatever -mhe is. The stage timeout is
        # the backstop instead. Re-evaluate a per-host cap after the scanner
        # upgrade (audit SC-1).
        "-nmhe",
        # End-of-run totals as JSON on stderr (stdout stays pure findings JSONL);
        # the long interval means effectively only the final line is printed.
        "-stats", "-sj", "-si", "3600",
    ]
    logger.info(f"nuclei command: {' '.join(command)}")
    findings = []

    stdout, stderr, status = await run_subprocess(command, timeout=TIMEOUT_SECONDS)
    # A timeout still returns what nuclei streamed before it was killed: keep
    # those findings and report the stage as partial, not failed.
    timed_out = status["status"] == "timeout"
    if status["status"] != "success" and not timed_out:
        logger.warning(f"nuclei {status['status']}: {status['detail']}")
        return findings, status

    lines = [line for line in stdout.strip().split('\n') if line]
    parse_errors = 0
    for line in lines:
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            parse_errors += 1
            continue

        template_name = data.get("info", {}).get("name", "Unknown")
        matched_at = data.get("matched-at", "")

        findings.append({
            "source": "nuclei",
            "type": "vulnerability",
            "title": f"{template_name}: {matched_at}",
            "raw_data": data,
        })

    if parse_errors:
        logger.warning(f"nuclei: {parse_errors} line(s) failed to parse as JSON")

    if timed_out:
        detail = f"{len(findings)} found (timed out after {TIMEOUT_SECONDS}s, partial results)"
        logger.warning(f"nuclei: {detail}")
        return findings, {"status": "success", "timed_out": True, "detail": detail}

    if lines and not findings:
        detail = f"could not parse any of {len(lines)} output line(s) as JSON"
        logger.warning(f"nuclei: {detail}")
        return findings, {"status": "failed", "detail": detail}

    logger.info(f"nuclei found {len(findings)} results")
    if not findings:
        logger.warning(f"nuclei returned 0 results. stdout snippet: {stdout[:500]!r}")

    early = _early_exit_status(_final_stats(stderr), len(findings))
    if early:
        logger.warning(f"nuclei: {early['detail']}")
        return findings, early

    return findings, status
