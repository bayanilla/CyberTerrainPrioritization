# Cyber Terrain Prioritization with Zeek: PCAP -> Zeek logs -> Cyber Terrain Prioritization, the same on Linux, macOS and Windows.
#
#   docker compose up -d            # upload page on http://127.0.0.1:8765/ (inside: 8080)
#   docker compose run --rm ctp analyze /data/case1 -o /runs/case1
#
# Multi-arch (linux/amd64, linux/arm64): the Zeek base image and DuckDB wheels exist for both.
# Nothing is downloaded at run time; see "Air-gapped networks and enclaves" in ARCHITECTURE.md.
ARG ZEEK_IMAGE=zeek/zeek:9.0.1
# Must match the Python in the Zeek image (Debian trixie: 3.13), since DuckDB is a compiled wheel.
ARG PYTHON_IMAGE=python:3.13-slim-trixie

# DuckDB (the one Python dependency) is fetched in a throwaway stage, so the final image needs
# no package manager, pip or network.
FROM ${PYTHON_IMAGE} AS deps
COPY requirements.txt /tmp/requirements.txt
# Behind a TLS-inspecting proxy, pass its CA: docker build --secret id=ca,src=corp-ca.pem .
RUN --mount=type=secret,id=ca,required=false \
    if [ -s /run/secrets/ca ]; then export PIP_CERT=/run/secrets/ca; fi; \
    pip install --no-cache-dir --disable-pip-version-check --target /deps -r /tmp/requirements.txt

FROM ${ZEEK_IMAGE}
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH=/usr/local/zeek/bin:$PATH
# Debian security fixes released since the Zeek image was built (the release workflow's Grype scan
# stops on HIGH or CRITICAL findings that have a fix). Build time only; nothing is fetched at run time.
# BuildKit reuses a cached RUN layer while its command text is the same, so without a new value here
# a cached layer keeps old packages forever. CI passes the date and Release its run id; a local
# `docker build` with no value keeps using the cache (pass --build-arg SECURITY_UPDATES=$(date +%F)).
ARG SECURITY_UPDATES=
RUN echo "Debian security updates: ${SECURITY_UPDATES:-cached}" \
 && apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get -y --no-install-recommends upgrade \
 && apt-get clean && rm -rf /var/lib/apt/lists/*
COPY --from=deps /deps /opt/ctp/deps
RUN python3 -c "import sys; sys.path.insert(0, '/opt/ctp/deps'); import duckdb; print('duckdb', duckdb.__version__)" \
 && groupadd --gid 1000 ctp \
 && useradd --uid 1000 --gid 1000 --home-dir /runs --no-create-home --shell /usr/sbin/nologin ctp \
 && mkdir -p /data /runs \
 && chown ctp:ctp /runs \
 && zeek --version

COPY ctp /opt/ctp/ctp
COPY samples /opt/ctp/samples
COPY docker/entrypoint.py /opt/ctp/entrypoint.py
COPY README.md CHANGELOG.md METHODS.md ARCHITECTURE.md DEVELOPMENT.md API.md LICENSE THIRD_PARTY_NOTICES.md /opt/ctp/
COPY docs /opt/ctp/docs
# Files keep their permissions from the checkout; make them readable by the non-root user even
# if some were saved as owner-only (mode 600), which otherwise crash-loops the container.
RUN chmod -R a+rX /opt/ctp \
 && python3 -m compileall -q /opt/ctp/ctp

# /data  your logs, scans and captures (mount read-only)
# /runs  results, temporary Parquet/DuckDB/Zeek files and settings (mount a disk with room)
ENV PYTHONPATH=/opt/ctp:/opt/ctp/deps \
    CTP_CONTAINER=1 \
    CTP_DATA_ROOT=/data \
    CTP_HOME=/runs/.ctp \
    CTP_WORKDIR=/runs/.tmp \
    CTP_ZEEK=/usr/local/zeek/bin/zeek \
    TMPDIR=/runs/.tmp \
    HOME=/runs
WORKDIR /runs
EXPOSE 8080
VOLUME ["/runs"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/', timeout=4)"]

ENTRYPOINT ["python3", "/opt/ctp/entrypoint.py"]
CMD ["serve"]
