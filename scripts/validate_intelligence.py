#!/usr/bin/env python3
"""Validates every JSON file under argus-intelligence/{services,technologies,
vulnerabilities}/ against argus-intelligence/schema.json.

Usage:
    python scripts/validate_intelligence.py

Exits 0 and prints a summary if every file is valid. Exits 1 and prints one
line per problem — file path, the exact field, and what's wrong — if
anything fails, so a malformed contributed entry is caught here instead of
silently breaking the intelligence loader at runtime (loader.py currently
just logs a warning and skips a file it can't parse, which is easy to miss).

Also checks every services/ entry's nmap_service_names against nmap's own
data (nmap-services and nmap-service-probes) from the worker image, and its
nmap_product_names against the p/.../ product fields of nmap-service-probes
(compared after normalizing case and spacing), so a made-up name fails. That data is read from $NMAP_DATADIR, or
/usr/local/share/nmap when run inside the image, or else out of the local
worker image ($ARGUS_WORKER_IMAGE, default argus-sentinel-worker) via Docker;
if none is available the check fails rather than being skipped.

Also runnable as a pytest test (see backend/tests/test_intelligence_schema.py),
which calls validate() directly and asserts no errors.
"""
import json
import os
import re
import subprocess
import sys
import urllib.parse
from pathlib import Path

try:
    import jsonschema
except ImportError:
    print("error: the 'jsonschema' package is required — pip install jsonschema", file=sys.stderr)
    sys.exit(1)

REPO_ROOT = Path(__file__).resolve().parent.parent
INTELLIGENCE_DIR = REPO_ROOT / "argus-intelligence"
SCHEMA_PATH = INTELLIGENCE_DIR / "schema.json"
CATEGORIES = ("services", "technologies", "vulnerabilities")
# Matched by finding type, not by an nmap service name (see SCHEMA.md).
NOT_NMAP_MATCHED = {"generic_port", "subdomain"}
NMAP_SHARE = "/usr/local/share/nmap"


def _relative(path: Path) -> str:
    try:
        return str(path.relative_to(REPO_ROOT))
    except ValueError:
        return str(path)


def check_link_schemes(data: dict) -> list[str]:
    """learning_resources are rendered as clickable links, so each must be an
    http or https URL with a host. The schema's own "format": "uri" is not
    enforced by jsonschema without extra packages, and javascript:, data: and
    file: URLs are valid URIs, so this is checked explicitly (audit AS-4)."""
    errors = []
    links = data.get("learning_resources")
    for i, link in enumerate(links if isinstance(links, list) else []):
        if not isinstance(link, str):
            continue  # the schema reports the wrong type
        parts = urllib.parse.urlsplit(link)
        if (parts.scheme not in ("http", "https") or not parts.netloc
                or link != link.strip() or any(c.isspace() or ord(c) < 32 for c in link)):
            errors.append(f"field 'learning_resources.{i}' — {link!r} must be an http:// or https:// "
                          f"URL with no spaces (scheme {parts.scheme or 'none'!r} is not allowed)")
    return errors


def validate() -> list[str]:
    """Returns a list of human-readable error strings — empty if everything's valid."""
    errors: list[str] = []

    if not SCHEMA_PATH.exists():
        return [f"schema not found at {_relative(SCHEMA_PATH)}"]

    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())

    found_any_file = False
    for category in CATEGORIES:
        cat_dir = INTELLIGENCE_DIR / category
        if not cat_dir.is_dir():
            errors.append(f"{category}/: directory not found under {_relative(INTELLIGENCE_DIR)}")
            continue

        for json_file in sorted(cat_dir.glob("*.json")):
            found_any_file = True
            rel = _relative(json_file)

            try:
                data = json.loads(json_file.read_text(encoding="utf-8"))
            except json.JSONDecodeError as e:
                errors.append(f"{rel}: invalid JSON — {e.msg} (line {e.lineno}, column {e.colno})")
                continue

            for error in sorted(validator.iter_errors(data), key=lambda e: list(e.absolute_path)):
                field = ".".join(str(p) for p in error.absolute_path) or "(root)"
                errors.append(f"{rel}: field '{field}' — {error.message}")
            errors.extend(f"{rel}: {e}" for e in check_link_schemes(data))

    if not found_any_file:
        errors.append(f"no *.json files found under {_relative(INTELLIGENCE_DIR)}/{{{','.join(CATEGORIES)}}}/")

    return errors


def normalize_product(name: str) -> str:
    """Case and spacing only, as loader.match_nmap_product() compares them."""
    return " ".join(str(name).lower().split())


def _parse_nmap_names(services: str, probes: str) -> dict[str, set[str]]:
    names = {line.split()[0] for line in services.splitlines()
             if line.strip() and not line.startswith("#")}
    names |= {line.split()[1] for line in probes.splitlines()
              if line.startswith(("match ", "softmatch "))}
    # p/Product/ (any delimiter); "$1"-style products are filled in per host.
    products = {normalize_product(m.group(2)) for m in re.finditer(
        r"^(?:soft)?match \S+ .*? p([/|])(.*?)\1", probes, re.M) if "$" not in m.group(2)}
    return {"service": names, "product": products}


def nmap_known_names() -> tuple[dict[str, set[str]] | None, str]:
    """Every service name and fixed product name nmap can report, and where
    they came from (None if unavailable)."""
    datadir = Path(os.environ.get("NMAP_DATADIR", NMAP_SHARE))
    files = [datadir / "nmap-services", datadir / "nmap-service-probes"]
    if all(f.is_file() for f in files):
        return _parse_nmap_names(*(f.read_text(encoding="utf-8", errors="replace") for f in files)), str(datadir)
    image = os.environ.get("ARGUS_WORKER_IMAGE", "argus-sentinel-worker")
    split = "#--argus-split--"
    try:
        out = subprocess.run(
            ["docker", "run", "--rm", "--pull", "never", "--entrypoint", "sh", image, "-c",
             f'cat {NMAP_SHARE}/nmap-services; echo "{split}"; cat {NMAP_SHARE}/nmap-service-probes'],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=180)
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, f"docker not usable ({e})"
    if out.returncode != 0 or split not in out.stdout:
        return None, f"could not read nmap data from image {image}: {out.stderr.strip()[:200]}"
    return _parse_nmap_names(*out.stdout.split(split, 1)), f"image {image}"


def validate_nmap_service_names(known: dict[str, set[str]] | None = None) -> list[str]:
    """Each nmap-matched services/ entry lists real nmap service and product
    names, none claimed twice."""
    errors: list[str] = []
    source = "given set"
    if known is None:
        known, source = nmap_known_names()
        if known is None:
            return [f"nmap_service_names: cannot check against nmap's data: {source}"]
    owner: dict[tuple[str, str], str] = {}
    for json_file in sorted((INTELLIGENCE_DIR / "services").glob("*.json")):
        rel = _relative(json_file)
        try:
            entry = json.loads(json_file.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            continue  # already reported by validate()
        fields = {"service": entry.get("nmap_service_names") or [],
                  "product": [normalize_product(p) for p in entry.get("nmap_product_names") or []]}
        if json_file.stem in NOT_NMAP_MATCHED:
            if fields["service"] or fields["product"]:
                errors.append(f"{rel}: '{json_file.stem}' is matched by finding type; drop its nmap names")
            continue
        if not fields["service"] and not fields["product"]:
            errors.append(f"{rel}: missing nmap_service_names and nmap_product_names, "
                          "so no port finding can ever match it")
            continue
        for kind, names in fields.items():
            field = f"nmap_{kind}_names"
            for name in names:
                if name not in known[kind]:
                    errors.append(f"{rel}: {field} '{name}' is not a {kind} name nmap reports ({source})")
                if (kind, name) in owner:
                    errors.append(f"{rel}: {field} '{name}' is also claimed by {owner[kind, name]}")
                owner[kind, name] = rel
    return errors


def main() -> int:
    errors = validate() + validate_nmap_service_names()

    if errors:
        print(f"Intelligence library validation FAILED — {len(errors)} problem(s):\n", file=sys.stderr)
        for err in errors:
            print(f"  {err}", file=sys.stderr)
        print(f"\nSee {_relative(INTELLIGENCE_DIR / 'SCHEMA.md')} for field documentation "
              f"and {_relative(INTELLIGENCE_DIR / 'CONTRIBUTING.md')} for how to fix this.", file=sys.stderr)
        return 1

    total = sum(len(list((INTELLIGENCE_DIR / c).glob("*.json"))) for c in CATEGORIES)
    print(f"Intelligence library validation passed — {total} entries across {', '.join(CATEGORIES)}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
