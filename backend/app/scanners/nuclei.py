import json
import logging

from app.scanners.utils import normalize_target, run_subprocess

logger = logging.getLogger(__name__)

# Templates are selected by these tags, so every loaded template carries at
# least one of them (processor.py therefore ignores them when matching).
SELECT_TAGS = "exposure,misconfig,tech"

# Passive scope (rule in CLAUDE.md, "Nuclei passive scope"): Argus only
# observes. A template is excluded if its requests try to exploit, bypass a
# control, trick the server into reading or reaching something it shouldn't,
# inject attack-shaped input, change state, or read what a database or
# service stores (status or version info proving it answers without a login
# passes), judged by what it sends, not by its tags.
# This is the one list of exclusions; each entry says why. "-etags" wins over
# "-tags". scripts/check_passive_scope.py checks the result against Juice Shop.
EXCLUDE_TAGS = {
    "intrusive": "author-marked intrusive: writes to or stresses the target",
    "sqli": "SQL injection payloads",
    "xss": "script injection payloads",
    "ssrf": "makes the server fetch a URL of the template's choosing",
    "rce": "command or code execution payloads",
    "lfi": "local file inclusion payloads",
    "oast": "plants out-of-band callback URLs",
    "redirect": "open-redirect probes with attacker URLs",
    "traversal": "path traversal payloads",
    "injection": "template, header and CRLF injection payloads",
    "poisoning": "cache or Host-header poisoning",
    "fileupload": "uploads files to the target",
    "file-upload": "uploads files to the target",
    "upload": "uploads files to the target",
    "lfr": "local file read probes that the tags above miss",
    "metadata": "asks open proxies for cloud-metadata endpoints",
    "default-login": "logs in with default credentials",
}

EXCLUDE_IDS = {
    # Path traversal and local file reads
    "CVE-2021-26294": "../ file read",
    "ecology-info-leak": "../ file read",
    "web-config": "../ read of web.config",
    "prometheus-log": "../ file read",
    "git-config-nginxoffbyslash": "nginx alias off-by-slash traversal (/images../.git/config)",
    "tomcat-scripts": "..;/ path to reach protected Tomcat scripts",
    "caucho-resin-info-disclosure": "..;/ or /%20../ file read",
    "zhiyuan-oa-unauthorized": "..;/ auth bypass",
    "hikvision-env": "..;/ path to protected env file",
    "jinhe-oa-c6-upload-lfi": "FilePath=../ file read",
    "java-melody-exposed": "..;/ path to protected monitoring page",
    "marimo-unauth": "also requests //etc/motioneye/motion.conf, a file outside the web root",
    "clamav-unauth": "SCAN command makes the server read a filesystem path",
    # Filter and path-normalization bypasses
    "aem-crx-bypass": "..;/ dispatcher bypass",
    "aem-secrets": "..;/ dispatcher bypass",
    "aem-gql-servlet": "selector and ;%0a suffixes to slip past the AEM dispatcher",
    "aem-default-get-servlet": "///, selector and ;%0a paths to slip past the AEM dispatcher",
    "aem-login-status": "/// path to slip past the AEM dispatcher",
    "aem-hash-querybuilder": ".;%0aa.css suffix to slip past the AEM dispatcher",
    "aem-jcr-querybuilder": ".;%0aa.css suffix to slip past the AEM dispatcher",
    "aem-querybuilder-internal-path-read": ".;%0aa.css suffix to slip past the AEM dispatcher",
    "aem-querybuilder-bypass": ";x= suffix to slip past the dispatcher and read password hashes",
    "aem-querybuilder-json-servlet": "/// path to slip past the AEM dispatcher",
    "CVE-2021-28164": "%2e path segment to read WEB-INF/web.xml",
    "ibm-websphere-xml": "%2e path segment to read WEB-INF/web.xml",
    "CVE-2022-0540": "trailing ; to bypass Jira authentication",
    "CVE-2023-34092": "// prefix to bypass Vite's fs.deny",
    "CVE-2024-30269": ";.js suffix to bypass DataEase authentication",
    "springboot-env": "also requests /actuator;/env; to bypass access rules",
    "nginx-status-403-bypass": "../, ..;/ and encoded paths to get past a 403",
    "netgear-wnr614-auth-bypass": "%00 in the path to bypass authentication",
    "netis-info-leak": "// path prefix from the exploit-db PoC, a classic way past path filters",
    "CVE-2017-1000226": "POST with _method=GET to get past a user-enumeration block",
    "CVE-2021-39341": "X-HTTP-Method-Override to reach a REST route without auth",
    # Spoofed client identity
    "apache-server-status-localhost": "X-Forwarded-For/Forwarded 127.0.0.1 to pose as localhost",
    "jkstatus-manager": "X-Forwarded-For 127.0.0.1 to pose as localhost",
    "kong-status-endpoint": "spoofed client-IP headers set to 127.0.0.1",
    "symfony-conflicting-misconfig": "Forwarded/X-Forwarded-Host pointing at another host",
    "CVE-2025-12480": "Host: localhost to bypass Triofox access control",
    "CVE-2026-5032": "magic User-Agent that switches off W3 Total Cache's output filtering",
    "seeyon-unauth": "crafted enc token to get a session without logging in",
    "tongdaoa-auth-bypass": "overwrites _SESSION variables to get a session",
    # Attack-shaped input and memory-disclosure triggers
    "waf-detect": "sends <script>alert(1)</script> as a canary",
    "honeypot-detect": "sends ../etc/passwd and updatexml()",
    "unauthorized-h3csecparh-login": "code-injection payload in the uid parameter",
    "CVE-2023-48241": "%0A-separated parameters injected into a Solr query",
    "CVE-2026-8385": "attacker-chosen phpClass parameter",
    "CVE-2025-13920": "attacker-chosen table and column names",
    "fastjson-version": "{\"@type\": ...} deserialization probe",
    "laravel-debug-error": "null byte and metacharacter path to force an error",
    "graphql-directive-overloading": "repeated directives, a GraphQL DoS pattern",
    "CVE-2026-129244": "4,092-character stored-query ID to force an error",
    "CVE-2023-4966": "Citrix Bleed: oversized Host header to over-read memory",
    "CVE-2025-5777": "Citrix Bleed 2: malformed login body to over-read memory",
    "CVE-2026-3055": "crafted SAMLRequest to over-read NetScaler memory",
    "CVE-2023-22897": "request that leaks uninitialized memory",
    "CVE-2025-47813": "oversized UID cookie with an anonymous login",
    # Logs in (with any credentials, including blank, guest or anonymous)
    "CVE-2021-28150": "Basic guest:guest",
    "CVE-2024-28987": "SolarWinds Web Help Desk's hard-coded integration-user credentials",
    "CVE-2023-32077": "Netmaker's default master key as the Authorization header",
    "CVE-2022-22733": "logs in as guest/guest",
    "CVE-2023-3345": "logs in to WordPress, then reads data as that user",
    "CVE-2023-47117": "logs in, then PATCHes a view",
    "CVE-2025-55190": "logs in to Argo CD",
    "CVE-2023-6421": "submits a guessed download password",
    "cluster-trino-admin-login": "logs in to Trino with no password",
    "trino-unauth-cluster": "logs in to Trino with a random user and no password",
    "exist-db-dashboard-access": "logs in to eXist-db with an empty password",
    "dbgate-anonymous-access": "requests an anonymous DbGate login",
    "dahua-icc-backdoor-user": "logs in with a known backdoor account",
    "ruijie-nbr1300g-exposure": "Basic guest:guest, then runs a CLI command",
    "webdav-enabled": "Basic anonymous:anonymous",
    "smb-anonymous-access": "SMB null-session login",
    "unauth-vnc-server-detect": "VNC login with a blank password",
    "unauth-psql": "logs in to Postgres as postgres and runs a query",
    "tidb-unauth": "logs in to TiDB as root",
    "clickhouse-unauth": "logs in to ClickHouse as the default user",
    # Changes state on the target
    "nacos-create-user": "creates and deletes a Nacos user (tagged 'instrusive', a typo)",
    "tamronos-user-creation": "creates a user",
    "dragonfly-public-signup": "registers an account",
    "CVE-2026-45332": "creates the first admin user",
    "wyse-devicegroup-register": "registers a device",
    "CVE-2024-44762": "submits a password change",
    "CVE-2025-62512": "submits a password-reset request",
    "CVE-2025-69200": "triggers a backup",
    "CVE-2026-41473": "writes to the CyberPanel database",
    "CVE-2026-77318": "PUT that makes the server connect to 127.0.0.1",
    "wp-h5vp-fpd": "creates a video record",
    "unauthenticated-varnish-cache-purge": "PURGEs the cache",
    "aspx-debug-mode": "sends a DEBUG stop-debug command",
    # Reaches other hosts or uses secrets found on the target
    "open-proxy-external": "uses the target as a proxy to other hosts",
    "imgproxy-unauth": "makes the server fetch an image from upload.wikimedia.org",
    "open-socks-proxy": "SOCKS CONNECT through the target",
    "github-personal-access": "tries a found token against GitHub",
    "gitlab-personal-token": "tries a found token against GitLab",
    "google-gemini-key-exposure": "tries a found key against Google",
    "mapbox-token-disclosure": "tries a found token against Mapbox",
    "npm-access-token": "tries a found token against npm",
    "rubygems-api-key": "tries a found key against RubyGems",
    "slack-bot-token": "tries a found token against Slack",
    "slack-user-token": "tries a found token against Slack",
    "sonarqube-cloud-token": "tries a found token against SonarCloud",
    "square-access": "tries a found token against Square",
    "stackhawk-api": "tries a found key against StackHawk",
    "stripe-secret-key": "tries a found key against Stripe",
    "telegram-bot-token": "tries a found token against Telegram",
    "zenscrape-api-key": "tries a found key against Zenscrape",
    "zenserp-api-key": "tries a found key against Zenserp",
    "intercom-identity-misconfiguration": "sends a found app ID and an email to Intercom",
    # Reads what a database or service stores. Proving it answers without a
    # login with status or version info passes (Redis INFO, memcached stats,
    # SHOW STATUS, Docker /_ping and /version, etcd /v3/auth/status).
    "brickcom-camera-unauth-snapshot": "downloads a camera image",
    "mongodb-unauth": "reads the MongoDB server log (getLog)",
    "exposed-zookeeper": "lists the ZooKeeper data tree (getChildren /)",
    "sap-router-info-leak": "reads SAProuter's route table and connected clients",
    "apache-rocketmq-broker-unauth": "reads a RocketMQ topic's routing data",
    "CVE-2019-20933": "lists InfluxDB databases (SHOW DATABASES)",
    "clickhouse-unauth-api": "lists ClickHouse databases (SHOW DATABASES)",
    "greptimedb-unauth": "lists GreptimeDB tables (SHOW TABLES)",
    "elasticsearch": "lists Elasticsearch indices and searches all documents",
    "apache-couchdb-unauth": "reads CouchDB's stored server configuration",
    "http-etcd-unauthenticated-api-data-leak": "reads the roles stored in etcd",
    "unauth-etcd-server": "reads the keys stored in etcd",
    "couchbase-buckets-api": "lists Couchbase buckets",
    "chroma-api-exposure": "lists ChromaDB collections",
    "unauth-qdrantui": "lists Qdrant collections",
    "meilisearch-unauth": "lists Meilisearch indexes",
    "grafana-loki-api-exposure": "reads Loki's stored log labels",
    "grafana-unauth-access": "lists Grafana dashboards, users and data sources",
    "unauthenticated-mongo-express": "reads MongoDB's admin.system.users collection",
    "confluent-schema-registry-unauth": "lists the stored schema subjects",
    "cockroachdb-information-disclosure": "reads CockroachDB's recent SQL statements",
    "argo-workflows-unauth": "lists Argo workflows",
    "kubernetes-pods-api": "lists the kubelet's pods",
    "kubernetes-web-view": "reads a cluster's resources through Kubernetes Web View",
    "CVE-2022-45933": "reads kube-system objects through KubeView",
    "CVE-2023-22478": "reads KubePi's login logs",
    "CVE-2023-22480": "downloads a cluster kubeconfig from KubeOperator",
    "CVE-2023-28432": "makes MinIO return its environment, root credentials included",
    "docker-daemon-exposed": "lists the Docker daemon's containers",
    "misconfigured-docker": "lists the Docker daemon's images",
    "docker-registry": "lists a Docker registry's repositories",
    "blockchain-rpc-txpool-exposed": "reads a node's pending transactions (txpool_content)",
    "sap-abapreadsyslog-disclosure": "reads SAP's system log through SAPControl",
    "sap-getenvironment-disclosure": "reads the SAP instance's environment through SAPControl",
    "sap-listconfigfiles-disclosure": "lists SAP's configuration files through SAPControl",
    "sap-listlogfiles-disclosure": "lists SAP's log files through SAPControl",
    "sap-readlogfile-disclosure": "reads an SAP developer trace log through SAPControl",
    "salesforce-community-misconfig": "reads Contact records through the Aura API",
    # Found by the static check (scripts/check_passive_scope.py --static)
    "CVE-2021-44848": "calls the password-change endpoint for the administrator account",
    "CVE-2024-6845": "sends a crafted key value to make the plugin return its stored OpenAI key",
    "nacos-version": "sends empty accessToken and username parameters, the form used against Nacos's auth filter",
    "oauth2-detect": "attempts a token exchange with a placeholder client secret",
}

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
# skipped the host sent 4.8-27%. On v3.11.1 complete Juice Shop runs send
# slightly more than planned (5369/5330), so the threshold still holds.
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


def build_command(targets: list[str]) -> list[str]:
    """The production nuclei argv (also run by scripts/check_passive_scope.py)."""
    command = ["/usr/local/bin/nuclei"]
    for t in targets:
        command += ["-u", t]
    command += [
        "-jsonl", "-silent",
        "-severity", "info,low,medium,high,critical",
        "-tags", SELECT_TAGS,
        "-etags", ",".join(EXCLUDE_TAGS),
        "-eid", ",".join(EXCLUDE_IDS),
        "-t", "/opt/nuclei-templates",  # version pinned in backend/Dockerfile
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
        # No host skipping. v3.3.9 dropped the whole target on the first
        # "connection refused" to ANY port of the host. v3.11.1 fixes that (it
        # now skips only the dead host:port), but host skipping saves little:
        # a fully unresponsive address took 116 s with -nmhe (2026-12-06), far
        # inside the 900 s stage timeout, which stays the backstop.
        "-nmhe",
        # End-of-run totals as JSON on stderr (stdout stays pure findings JSONL);
        # the long interval means effectively only the final line is printed.
        "-stats", "-sj", "-si", "3600",
    ]
    return command


async def run(targets: list[str]) -> tuple[list[dict], dict]:
    # A target already carrying a scheme is a confirmed-live URL (with the
    # real port) handed down from httpx — keep it as-is rather than
    # normalizing it back down to a bare hostname and losing that port.
    targets = [t if "://" in t else normalize_target(t) for t in targets]
    logger.info(f"Starting nuclei scan for {len(targets)} target(s)")
    command = build_command(targets)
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
