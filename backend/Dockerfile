# Scanner versions are pinned, and every download is checked against the
# SHA-256 its project publishes (taken from the release's checksums file, or
# nmap.org/dist/sigs for nmap). To upgrade: change the version and its hash
# together, then rebuild.

# The python base is pinned by digest (Dependabot's docker ecosystem proposes
# updates); the runtime stage still runs `apt-get upgrade` for newer OS fixes.
# --- Stage 1: ProjectDiscovery binaries and nuclei-templates ----------------
FROM python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34 AS fetch

ARG SUBFINDER_VERSION=2.17.0
ARG SUBFINDER_SHA256=a39c3e5c7a26ef3c430915c4d6cbf7716a00f26769a75e9405aba796142eba37
ARG HTTPX_VERSION=1.13.0
ARG HTTPX_SHA256=8abb0789135f08b6f22033a3dd0506e5ac921634c938cc6f1f72416ebe76e4ec
ARG NUCLEI_VERSION=3.11.1
ARG NUCLEI_SHA256=ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6
# Templates are pinned too, so a scan can be reproduced: the hash is the one
# published in the release's nuclei-templates-<ver>_checksums.txt.
ARG NUCLEI_TEMPLATES_VERSION=10.5.4
ARG NUCLEI_TEMPLATES_SHA256=403b5f3f23386ff59f044f374206125f75d8f777af844c53af12e498a8dc88e2

RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates unzip \
    && rm -rf /var/lib/apt/lists/*

# ProjectDiscovery httpx, NOT the Python httpx package.
RUN set -eu; mkdir -p /out/bin; \
    fetch() { \
      curl -fsSL -o "/tmp/$1.zip" "https://github.com/projectdiscovery/$1/releases/download/v$2/$1_$2_linux_amd64.zip"; \
      echo "$3  /tmp/$1.zip" | sha256sum -c -; \
      unzip -q "/tmp/$1.zip" "$1" -d /out/bin; \
      rm "/tmp/$1.zip"; \
    }; \
    fetch subfinder "$SUBFINDER_VERSION" "$SUBFINDER_SHA256"; \
    fetch httpx "$HTTPX_VERSION" "$HTTPX_SHA256"; \
    fetch nuclei "$NUCLEI_VERSION" "$NUCLEI_SHA256"; \
    curl -fsSL -o /tmp/templates.tar.gz \
      "https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v${NUCLEI_TEMPLATES_VERSION}.tar.gz"; \
    echo "$NUCLEI_TEMPLATES_SHA256  /tmp/templates.tar.gz" | sha256sum -c -; \
    mkdir -p /out/nuclei-templates; \
    tar xzf /tmp/templates.tar.gz -C /out/nuclei-templates --strip-components=1; \
    rm /tmp/templates.tar.gz

# --- Stage 2: nmap from the upstream source release -------------------------
# Debian ships an older nmap; the bundled libraries keep the runtime image free
# of a compiler and extra -dev packages.
FROM python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34 AS nmap

ARG NMAP_VERSION=7.993
ARG NMAP_SHA256=270e55f04915bfcecb5db8feb959d4c5ba86a48c094520a4f1c07571e1c79c59

RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential bzip2 ca-certificates curl libssl-dev zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*
RUN set -eu; \
    curl -fsSL -o /tmp/nmap.tar.bz2 "https://nmap.org/dist/nmap-${NMAP_VERSION}.tar.bz2"; \
    echo "$NMAP_SHA256  /tmp/nmap.tar.bz2" | sha256sum -c -; \
    tar xjf /tmp/nmap.tar.bz2 -C /tmp; \
    cd "/tmp/nmap-${NMAP_VERSION}"; \
    ./configure --prefix=/usr/local --without-zenmap --without-ndiff --without-nping --without-ncat \
      --with-libpcap=included --with-libpcre=included --with-liblua=included \
      --with-libssh2=included >/dev/null; \
    make -j"$(nproc)" >/dev/null; \
    make install >/dev/null

# --- Runtime -----------------------------------------------------------------
FROM python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34

WORKDIR /app

COPY --from=fetch /out/bin/ /usr/local/bin/
COPY --from=fetch /out/nuclei-templates /opt/nuclei-templates
COPY --from=nmap /usr/local/bin/nmap /usr/local/bin/nmap
COPY --from=nmap /usr/local/share/nmap /usr/local/share/nmap

# Runs as an unprivileged user. nmap gets only CAP_NET_RAW, as a file
# capability, so it can still send raw SYN packets; Compose drops every other
# capability (see docker-compose.yml). NMAP_PRIVILEGED tells nmap to use it
# instead of falling back to a connect() scan for a non-root user.
# upgrade: the python base image lags Debian security updates (OpenSSL
# 3.5.10, zstd on 2026-12-06).
RUN apt-get update && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends ca-certificates libcap2-bin \
    && setcap cap_net_raw+eip /usr/local/bin/nmap \
    && apt-get purge -y libcap2-bin && apt-get autoremove -y && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10001 --create-home --shell /usr/sbin/nologin argus \
    # nuclei reads its default exclusions (tags dos, fuzz, bruteforce, local,
    # txt-service and weak-matcher files) from the user's config dir, not the
    # templates dir. Without this copy it would load ~10 more templates,
    # including open-proxy and fuzzing ones.
    && mkdir -p /home/argus/.config/nuclei \
    && cp /opt/nuclei-templates/.nuclei-ignore /home/argus/.config/nuclei/.nuclei-ignore \
    && chown -R argus:argus /home/argus/.config
ENV NMAP_PRIVILEGED=1

COPY requirements.txt .
# Everything, setuptools included (it replaces the base image's copy, which vendors
# vulnerable wheel and jaraco.context releases), comes from the hashed lockfile.
RUN pip install --no-cache-dir --require-hashes -r requirements.txt

COPY . .
RUN chmod +x start.sh \
    && nmap --version | head -1 && nuclei -version 2>&1 | tail -1 \
    && httpx -version 2>&1 | tail -1 && subfinder -version 2>&1 | tail -1

USER argus

# Through sh, not exec'd directly: the compose files bind-mount ./backend over /app,
# and on a Linux host the mounted start.sh has the file's git mode, not the chmod above.
CMD ["sh", "./start.sh"]
