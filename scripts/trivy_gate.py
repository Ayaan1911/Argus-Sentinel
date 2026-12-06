"""Summarize Trivy image reports and fail on any CRITICAL vulnerability.

Usage: python scripts/trivy_gate.py NAME=report.json [NAME=report.json ...]
Each report comes from `trivy image --format json`. Prints a Markdown summary
(counts per image and severity, then every CRITICAL and HIGH with its fixed
version, if one exists) to stdout; CI appends it to the job summary. HIGH and
below are reported, not enforced. Exits 1 if any image has a CRITICAL.
"""
import json
import sys
from collections import Counter

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")


def vulns(report: dict):
    for result in report.get("Results") or []:
        for v in result.get("Vulnerabilities") or []:
            yield result.get("Target", "?"), v


def main(args: list[str]) -> int:
    rows, details, failed = [], [], []
    for arg in args:
        name, path = arg.split("=", 1)
        with open(path, encoding="utf-8") as f:
            found = list(vulns(json.load(f)))
        counts = Counter(v.get("Severity", "UNKNOWN") for _, v in found)
        rows.append(f"| {name} | " + " | ".join(str(counts[s]) for s in SEVERITIES) + f" | {len(found)} |")
        if counts["CRITICAL"]:
            failed.append(name)
        for target, v in found:
            if v.get("Severity") in ("CRITICAL", "HIGH"):
                details.append(f"| {name} | {v['Severity']} | {v.get('VulnerabilityID')} | {v.get('PkgName')} "
                               f"{v.get('InstalledVersion', '')} | {v.get('FixedVersion') or 'no fix released'} "
                               f"| {target} |")
    print("## Trivy image scan\n")
    print("Fails on any CRITICAL; HIGH and below are reported only.\n")
    print("| Image | " + " | ".join(SEVERITIES) + " | Total |")
    print("|---|" + "---|" * (len(SEVERITIES) + 1))
    print("\n".join(rows))
    print(f"\n**{'FAIL: CRITICAL in ' + ', '.join(failed) if failed else 'PASS: no CRITICAL'}**\n")
    if details:
        print(f"<details><summary>CRITICAL and HIGH ({len(details)})</summary>\n")
        print("| Image | Severity | ID | Package | Fixed in | Target |\n|---|---|---|---|---|---|")
        print("\n".join(sorted(set(details))))
        print("\n</details>")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
