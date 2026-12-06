import re
from collections import Counter

from app.intelligence.loader import get_intelligence_loader
from app.engines import reasoning_engine, confidence_engine
from app.scanners.nuclei import SELECT_TAGS


def _distinctive_tags(vulns: dict) -> set[str]:
    """Tags that can tell one vulnerability entry from another: listed by
    exactly one entry, and not one of the tags the scan selects templates by
    (every loaded template carries one of those). Counting "exposure" or
    "config" made ties that load order broke, e.g. Prometheus metrics got
    CI/CD-config guidance; "misconfig" sent every misconfig template to
    missing security headers."""
    counts = Counter(t for e in vulns.values() for t in {str(x).lower() for x in e.get("nuclei_tags", [])})
    return {t for t, n in counts.items() if n == 1} - set(SELECT_TAGS.split(","))


# What a stored finding keeps of a Nuclei match: proof that something is
# exposed, never what was exposed. The request, response, extracted values and
# curl command can hold the very secret a template found (a .env body, a key),
# so they are dropped before saving. Scoring needs only "info" and
# "template-id"; the rest locates the match.
NUCLEI_KEEP = ("template-id", "info", "matched-at", "matcher-name", "timestamp",
               "type", "host", "ip", "port", "scheme", "url")


def stored_raw_data(finding_type: str, raw_data: dict) -> dict:
    """raw_data as it may be saved and returned by the API. nmap's script
    output (fingerprint-strings holds raw service responses) is dropped too:
    the signals scoring uses are parsed from it at scan time (nmap.py)."""
    if finding_type == "vulnerability":
        return {k: raw_data[k] for k in NUCLEI_KEEP if k in raw_data}
    return {k: v for k, v in raw_data.items() if k != "scripts"}


class FindingProcessor:
    def __init__(self):
        self.loader = get_intelligence_loader()
        self.distinctive_tags = _distinctive_tags(self.loader.data.get("vulnerabilities", {}))

    def _match_vuln_entry(self, raw_data: dict, title: str):
        """Match a nuclei finding to an Intelligence Library vulnerability entry.

        Data-driven — reads each vulnerabilities/*.json entry's own
        "nuclei_tags"/"title_keywords" fields rather than a hardcoded
        tag->entry map, so a new vulnerability entry becomes matchable just
        by adding the JSON file (see argus-intelligence/CONTRIBUTING.md) —
        no code change needed here.

        Strategy:
        0. Exact template ID listed in an entry's "nuclei_template_ids".
        1. Tag-based match on distinctive tags only (see _distinctive_tags):
           the entry sharing the most of them wins. Generic tags such as
           "exposure" never decide the match on their own.
        2. Title keyword fallback.
        3. Returns None if no match found.
        """
        info = raw_data.get("info", {})
        tags = {str(tag).lower() for tag in info.get("tags", [])} & self.distinctive_tags
        title_l = title.lower()
        vulns = self.loader.data.get("vulnerabilities", {})

        template_id = str(raw_data.get("template-id", ""))
        for entry in vulns.values():
            if template_id and template_id in entry.get("nuclei_template_ids", []):
                return entry

        best_entry, best_score = None, 0
        for entry in vulns.values():
            entry_tags = {str(t).lower() for t in entry.get("nuclei_tags", [])}
            score = len(tags & entry_tags)
            if score > best_score:
                best_entry, best_score = entry, score
        if best_entry:
            return best_entry

        for entry in vulns.values():
            keywords = entry.get("title_keywords", [])
            if any(str(kw).lower() in title_l for kw in keywords):
                return entry

        return None

    def _fallback_service_entry(self, raw_data: dict, title: str):
        """For vuln findings that didn't match a vuln class, try matching a service/tech entry."""
        info = raw_data.get("info", {})
        tags = {str(tag).lower() for tag in info.get("tags", [])}
        title_l = title.lower()
        response = str(raw_data.get("response", "")).lower()

        # Whole word or a real SSH banner: a substring match sent "RSSHub" here.
        if "ssh" in tags or re.search(r"\bssh\b", title_l) or response.startswith("ssh-"):
            return self.loader.get_service("ssh")
        # The apache entry is the Apache HTTP Server. The "apache" tag also
        # marks Tomcat, CouchDB, Hive, Airflow and even Jenkins templates, and
        # Tomcat's header is "Server: Apache-Coyote".
        if ("httpd" in tags or re.search(r"apache (http server|httpd)", title_l)
                or re.search(r"^server: apache(/|\s|$)", response, re.M)):
            return self.loader.get_technology("apache")

        return None

    def process(self, raw_finding: dict, scan_id: str, audience: str) -> dict:
        f_type = raw_finding.get("type", "").lower()
        title = raw_finding.get("title", "")
        raw_data = raw_finding.get("raw_data", {})
        source = raw_finding.get("source", "unknown")

        kb_entry = None
        if f_type in ["port", "service"]:
            # nmap's product first (a product such as an HTTP API is
            # reported as service "http"), then its service name, e.g.
            # "domain" -> services/dns.json
            kb_entry = (self.loader.match_nmap_product(raw_data.get("product", ""))
                        or self.loader.match_nmap_service(raw_data.get("service", "")))
            # Fallback: unidentified/tcpwrapped ports get generic port guidance
            if kb_entry is None:
                kb_entry = self.loader.get_service("generic_port")
        elif f_type == "technology":
            kb_entry = None
            # httpx's tech-detect list (e.g. "jQuery:3.4.1") is a more
            # reliable signal for known frameworks/libraries than the page's
            # own <title>, which is usually the site's own branding rather
            # than the software name.
            for t in raw_data.get("tech", []) or []:
                tech_name = str(t).split(":")[0].strip()
                kb_entry = self.loader.get_technology(tech_name)
                if kb_entry:
                    break
            # Then httpx's Server header and page title, matched exactly
            # (e.g. MinIO's console reports "MinIO Console" in both).
            if kb_entry is None:
                kb_entry = (self.loader.get_technology(raw_data.get("webserver", ""))
                            or self.loader.get_technology(raw_data.get("title", "")))
            # Fallback: unmatched tech findings (e.g. Live Host) get generic live_host guidance
            if kb_entry is None:
                kb_entry = self.loader.get_technology("live_host")
        elif f_type == "subdomain":
            kb_entry = self.loader.get_service("subdomain")
        elif f_type == "vulnerability":
            # Primary: tag+keyword based vuln class match
            kb_entry = self._match_vuln_entry(raw_data, title)
            # Fallback: service/tech match (e.g. SSH-related nuclei findings)
            if kb_entry is None:
                kb_entry = self._fallback_service_entry(raw_data, title)

        if kb_entry is None:
            kb_entry = {}

        reasoning_res = reasoning_engine.calculate_risk(f_type, raw_data, kb_entry)
        confidence_res = confidence_engine.calculate_confidence(source, raw_data, kb_entry or None)

        risk_level = reasoning_res.risk_level

        if risk_level in ["critical", "high"]:
            biz_impact = "Significant business risk"
        elif risk_level == "medium":
            biz_impact = "Moderate business risk"
        else:
            biz_impact = "Minimal business risk"

        audience_data = kb_entry.get("audience_guidance", {})
        # Return the full guidance map so the UI can switch personas freely.
        # Also include the scan-time audience as a convenience key.
        guidance = dict(audience_data) if audience_data else {}

        return {
            "scan_id": scan_id,
            "type": f_type,
            "title": title,
            "raw_data": stored_raw_data(f_type, raw_data),
            "severity": risk_level,
            "confidence": confidence_res.final_confidence,
            "risk_score": reasoning_res.total_score,
            "technical_impact": kb_entry.get("description", "Unknown"),
            "business_impact": biz_impact,
            "audience_guidance": guidance,
            "recommended_actions": kb_entry.get("recommended_actions", []),
            "learning_resources": kb_entry.get("learning_resources", []),
            "reasoning_breakdown": reasoning_res.reasoning_breakdown,
            "attack_patterns": kb_entry.get("attack_patterns", []),
            "related_findings": kb_entry.get("related_findings", []),
            "correlation_modifier": 0.0,
            "final_risk_score": reasoning_res.total_score
        }
