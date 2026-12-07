import json
import logging

from app.scanners.utils import normalize_target, run_subprocess

logger = logging.getLogger(__name__)

# Templates are selected by these tags, so every loaded template carries at
# least one of them (processor.py therefore ignores them when matching).
SELECT_TAGS = "exposure,misconfig,tech"

# Passive scope (rule in CLAUDE.md, "Nuclei passive scope"): Argus is designed to be
# passive, and every loaded template is checked against this rule and listed in
# scripts/passive_scope_manifest.json. A template is excluded if its requests try to exploit, bypass a
# control, trick the server into reading or reaching something it shouldn't,
# inject attack-shaped input, change state, read what a database or service
# stores (status or version info proving it answers without a login passes),
# or query a web application's data store for records (fetching a fixed
# resource it publishes at a URL passes), judged by what it sends, not by
# its tags.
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
    # Pulls records from a web application's data store (CLAUDE.md): a query or
    # action, not a fixed resource the server publishes at a URL.
    "CVE-2019-3401": "lists Jira's saved filters",
    "CVE-2020-26413": "GraphQL query listing GitLab users and emails",
    "CVE-2020-26876": "reads a WP Courses lesson through the REST API",
    "CVE-2020-36723": "exports ListingPro's users",
    "CVE-2021-37305": "looks up the admin user record in Jeecg Boot",
    "CVE-2022-24819": "lists XWiki users through the suggest API",
    "CVE-2022-31260": "exports ResourceSpace metadata as CSV",
    "CVE-2022-34049": "exports the router's logs",
    "CVE-2022-44356": "exports the router's logs",
    "CVE-2022-48164": "exports the router's logs",
    "CVE-2022-48165": "exports the router's logs",
    "CVE-2022-48166": "exports the router's logs",
    "CVE-2023-4168": "runs an ad-listing search returning user data",
    "CVE-2023-41735": "WordPress export action returning subscribers",
    "CVE-2023-42442": "lists JumpServer terminal sessions",
    "CVE-2023-43472": "lists MLflow experiments",
    "CVE-2023-50719": "searches XWiki for stored password properties",
    "CVE-2023-50720": "searches XWiki for stored email addresses",
    "CVE-2023-5561": "searches WordPress users by email through the REST API",
    "CVE-2023-6214": "WordPress AJAX action returning WooCommerce orders",
    "CVE-2024-0235": "WordPress AJAX action returning EventON users",
    "CVE-2024-0593": "WordPress AJAX action returning a job record",
    "CVE-2024-0881": "WordPress AJAX search returning posts",
    "CVE-2024-1208": "reads LearnDash questions through the REST API",
    "CVE-2024-1209": "reads LearnDash assignments through the REST API",
    "CVE-2024-1210": "reads LearnDash quizzes through the REST API",
    "CVE-2024-1380": "WordPress AJAX action exporting Relevanssi's query log",
    "CVE-2024-45591": "reads XWiki document history",
    "CVE-2024-6235": "reads a session secret from NetScaler Console's config API",
    "CVE-2024-6455": "WordPress AJAX action returning widget content",
    "CVE-2024-7786": "reads Sensei email templates through the REST API",
    "CVE-2025-12536": "reads SureForms forms through the REST API",
    "CVE-2025-13315": "RPC action returning Twonky's log file",
    "CVE-2025-54125": "reads an XWiki user record as XML",
    "CVE-2025-58226": "WordPress AJAX action returning posts",
    "CVE-2025-60188": "reads Atarim records through the REST API",
    "CVE-2026-108123": "reads WP Booking System email logs",
    "CVE-2026-108578": "reads stored SMS messages",
    "CVE-2026-109991": "reads WooCommerce order pages by order ID",
    "CVE-2026-110706": "Postie action that fetches mail",
    "CVE-2026-115574": "lists Zulip users with their profile fields",
    "CVE-2026-116485": "reads cached records from danmu_api",
    "CVE-2026-118168": "reads user emails through MapPress",
    "CVE-2026-120846": "queries a private post type through the feed",
    "CVE-2026-123704": "reads WooCommerce administrator emails through the REST API",
    "CVE-2026-130352": "lists phpMyFAQ FAQs with private notes",
    "CVE-2026-130353": "lists phpMyFAQ FAQs with author emails",
    "CVE-2026-1314": "WordPress AJAX action returning posts",
    "CVE-2026-2025": "searches WordPress administrators by email",
    "CVE-2026-2262": "lists Easy Appointments bookings",
    "CVE-2026-23486": "lists Blinko users",
    "CVE-2026-24124": "lists Dragonfly jobs",
    "CVE-2026-26265": "reads Discourse private user fields",
    "CVE-2026-27454": "reads Discourse post revisions",
    "CVE-2026-27796": "lists Homarr integrations",
    "CVE-2026-27833": "searches Piwigo history",
    "CVE-2026-27934": "reads Discourse user actions by ID",
    "CVE-2026-27944": "downloads an Nginx UI backup",
    "CVE-2026-31882": "lists Dagu DAGs and events",
    "CVE-2026-33638": "lists Ech0 users",
    "CVE-2026-33669": "reads SiYuan documents through the publish API",
    "CVE-2026-33670": "lists SiYuan documents through the publish API",
    "CVE-2026-40151": "lists PraisonAI agents",
    "CVE-2026-61426": "lists PraisonAI agents",
    "CVE-2026-4106": "WordPress AJAX action returning WooCommerce orders",
    "CVE-2026-42461": "reads Arcane templates and their env content",
    "CVE-2026-47717": "reads FUXA project data",
    "CVE-2026-52815": "searches Gogs repositories and reads org teams",
    "CVE-2026-56782": "downloads Gorse's database dump",
    "CVE-2026-6639": "WordPress AJAX action returning task results",
    "CVE-2026-71427": "GraphQL query returning WordPress post content",
    "CVE-2026-72788": "reads SiYuan's config through the publish API",
    "CVE-2026-8237": "reads a Concrete CMS message by ID",
    "CVE-2026-8679": "reads AudioIgniter playlists by ID",
    "CVE-2026-87842": "WordPress AJAX action returning a stored login token",
    "CVE-2026-93389": "reads cached WooCommerce carts",
    "CVE-2026-116817": "lists Bull Board queues and their jobs",
    "CVE-2026-8839": "reads a MapPress map record",
    "aem-dump-contentnode": "dumps AEM's content tree (.infinity.json)",
    "aem-merge-metadata-servlet": "reads metadata of a repository path in AEM",
    "aem-querybuilder-feed-servlet": "runs an AEM QueryBuilder feed query",
    "aic-intelligent-password-exposure": "reads stored login records",
    "apicurio-registry-unauth": "searches Apicurio's stored artifacts",
    "bitbucket-public-repository": "lists Bitbucket repositories",
    "casdoor-users-password": "lists Casdoor users",
    "chroma-db-unauth": "lists ChromaDB collections",
    "download-monitor-unauth-log-export": "WordPress action exporting download logs",
    "drupal-jsonapi-file-enum": "queries Drupal's file records through JSON:API",
    "drupal-user-enum-ajax": "lists Drupal users through autocomplete",
    "easycvr-info-leak": "lists EasyCVR users",
    "easycvr-user-info-disclosure": "lists EasyCVR users",
    "feiyuxing-info-leak": "lists the router's connected hosts",
    "flowise-chatflows-exposure": "lists Flowise chatflows",
    "freshrss-unauth": "reads FreshRSS logs",
    "gerrit-account-enum": "searches Gerrit accounts",
    "gitea-public-repo-exposure": "searches Gitea repositories",
    "gitlab-api-user-enum": "reads GitLab users by ID",
    "gitlab-public-repos": "lists GitLab projects",
    "infinitt-pacs-info-disclosure": "reads the admin user record",
    "jenkins-users-exposure": "lists Jenkins users",
    "jfrog-artifactory-exposure": "lists Artifactory repositories",
    "jfrog-artifactory-build-exposure": "lists Artifactory builds",
    "kiwitcms-json-rpc": "JSON-RPC User.filter listing Kiwi TCMS users",
    "kube-api-secrets": "reads Kubernetes secrets",
    "kube-api-deployments": "lists Kubernetes deployments",
    "kube-api-namespaces": "lists Kubernetes namespaces",
    "kube-api-nodes": "lists Kubernetes nodes",
    "kube-api-pods": "lists Kubernetes pods",
    "kube-api-services": "lists Kubernetes services",
    "kubeflow-dashboard-unauth": "lists Kubeflow pipeline runs",
    "langflow-api-exposure": "lists Langflow flows",
    "lvmeng-uts-disclosure": "lists UTS accounts",
    "magento-detect": "GraphQL query for customer downloadable products",
    "mailpit-app-info-disclosure": "lists Mailpit messages",
    "mlflow-unauth": "reads an MLflow experiment",
    "apache-spark-env": "lists Spark applications",
    "nacos-info-leak": "exports Nacos's stored configurations",
    "nessie-unauth": "lists Nessie's stored references",
    "nexus-repository-anonymous-access": "lists Nexus repositories",
    "openvpn-as-config-exposure": "reads stored OpenVPN user login profiles",
    "phpmyadmin-misconfiguration": "browses the information_schema database",
    "piwik-unauthenticated-access": "queries Matomo's visit data",
    "puppetdb-dashboard-unauth": "queries PuppetDB facts",
    "redmine-issues-exposure": "lists Redmine issues",
    "servicestack-requestlogs": "reads ServiceStack request logs",
    "sonarqube-projects-disclosure": "searches SonarQube projects",
    "sonarqube-public-projects": "lists SonarQube projects",
    "symfony-profiler": "lists Symfony profiler records",
    "tianqing-info-leak": "lists database table names and sizes",
    "tongda-contact-list-exposure": "lists Tongda OA contacts",
    "tongda-meeting-unauth": "lists Tongda OA calendar entries",
    "unauth-temporal-web-ui": "lists Temporal workflows",
    "unity-catalog-unauth": "lists Unity Catalog catalogs",
    "wp-superstorefinder-misconfig": "exports Superstorefinder store data",
    "zoneminder-system-log": "reads ZoneMinder's system log",
    "zqnb-educationcloud-exposure": "searches teacher records",
    # Found in the same review; these break the rule's other clauses
    # (forged tokens, logins, auth-bypass tricks, forced errors).
    "CVE-2022-38870": "sends Token: admin to the subscriber API",
    "CVE-2023-27584": "forges a JWT with Dragonfly's hard-coded secret",
    "genieacs-default-jwt": "forges a session cookie with GenieACS's default JWT secret",
    "nacos-authentication-bypass": "sends a forged accessToken to Nacos's user API",
    "hikvision-cam-info-exposure": "sends default credentials in the auth parameter",
    "firebase-detect": "sends an auth parameter with a placeholder secret",
    "default-spx-key": "tries default SPX profiler keys",
    "opentext-filr-guest-access": "logs in as guest",
    "teamcity-guest-login-enabled": "logs in as guest",
    "avtech-auth-bypass": "uses the .cab path trick to bypass AVTECH's login and read accounts",
    "avtech-unauth-file-download": "uses the .cab path trick to bypass AVTECH's login",
    "CVE-2024-49357": "makes the server read a file path chosen by the template",
    "CVE-2024-5421": "makes the device list its filesystem root",
    "CVE-2026-35413": "bypasses Directus's introspection control",
    "CVE-2026-44478": "sends an empty recovery token to bypass Hoppscotch's check",
    "CVE-2026-71209": "uses an r= parameter trick to bypass Audiobookshelf's auth",
    "CVE-2026-39364": "uses ?raw?? to bypass Vite's file-serving allowlist",
    "CVE-2021-37598": "adds ?x=1 to bypass WP Cerber's REST block",
    "CVE-2022-34046": "adds ?r=52300 to bypass WAVLINK's access control",
    "CVE-2022-34047": "adds ?r=52300 to bypass WAVLINK's access control",
    "wp-security-hidden-login-exposure": "calls the logout action to reveal a hidden login page",
    "yonyou-nc-info-leak": "calls a createBBSRelease action",
    "aem-debugging-libraries": "requests AEM's clientlib rebuild page",
    "vbulletin-path-disclosure": "sends array-typed parameters to force a PHP error",
    "tomcat-stacktraces": "sends a malformed character to force an exception",
    # Found by the independent verification (N-9); the static check's rules were tightened with these as test cases.
    "aem-cached-pages": "CQ-Handle and CQ-Path headers make the dispatcher flush cached pages (a state change)",
    "bitbucket-auth-bypass": "/admin%20/db: a trailing-space path to get past Bitbucket's authentication",
    "ruijie-excu-shell": "sends a CLI command (Command1: show running-config) in a header to the switch's EXCU_SHELL",
    "linkerd-service-detect": "l5d-dtab header re-routes the request to another host (interact.sh)",
    "linkerd-badrule-detect": "l5d-dtab header injects a routing rule into the proxy",
    "CVE-2025-46565": "requests /.env/. after a 403, a trailing-dot path trick to get past the block",
    "CVE-2025-62126": "WordPress AJAX action that returns a ZIP of the plugin's stored data",
    "CVE-2024-48455": "POSTs the router's skk_get action, which returns its configuration and credentials",
    "CVE-2019-5513": "POSTs a get-configuration action to the Horizon broker (an action that pulls configuration)",
    "CVE-2026-82456": "opens an MCP session on the server and lists its tools",
    "CVE-2026-129131": "calls a protected Hilla endpoint (POST) to get past the login-required mode",
    "php-src-diclosure": "sends two request lines in one packet (unsafe raw) to exploit the PHP dev server's parser",
    "internal-ip-disclosure": "omits or empties the Host header to make the server reveal its internal address",
    "springboot-actuator": "also requests /actuator%72, an encoded path to get past route filters",
    "sap-getinstanceproperties-disclosure": "starts a SOAP session and pulls the instance's properties (more than version info)",
    "sonicwall-sslvpn-config-exposure": "X-Snwl-Api-Scope: extended widens what the API returns",
    "aspnet-version-detect": "requests /%3f to force an ASP.NET error page (like tomcat-stacktraces)",
    "aspnetmvc-version-disclosure": "requests /%3f to force an ASP.NET error page (like tomcat-stacktraces)",
    "s3-detect": "requests /%c0, an invalid encoded byte, to provoke an error page",
    "wpconfig-aws-keys": "also requests /%c0, an invalid encoded byte, to provoke an error page",
    "node-express-dev-env": "sends a malformed JSON body to force an exception and its stack trace",
    "js-libraries-detect": "headless template: drives a browser, which Argus does not run",
    "sap-spartacus": "headless template: drives a browser, which Argus does not run",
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
    # Not the argv: it carries the target list and the exclusion lists, and is in the source.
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
        logger.warning(f"nuclei returned 0 results ({len(stdout)} bytes of output)")

    early = _early_exit_status(_final_stats(stderr), len(findings))
    if early:
        logger.warning(f"nuclei: {early['detail']}")
        return findings, early

    return findings, status
