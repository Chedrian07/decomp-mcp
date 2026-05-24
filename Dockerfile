FROM eclipse-temurin:21-jdk-noble AS jdk

FROM python:3.12-bookworm

ARG GHIDRA_VERSION=12.0.4
ARG GHIDRA_DATE=20260303
ARG GHIDRA_ZIP_SHA256=c3b458661d69e26e203d739c0c82d143cc8a4a29d9e571f099c2cf4bda62a120
ARG JADX_VERSION=1.5.4
ARG JADX_ZIP_SHA256=f6f0d51a4af63e430045aa64c4f110b89b53e82eb596ccb3a4bd3f865adec70e

ENV GHIDRA_VERSION="${GHIDRA_VERSION}" \
    GHIDRA_DATE="${GHIDRA_DATE}" \
    GHIDRA_ZIP_SHA256="${GHIDRA_ZIP_SHA256}" \
    JADX_VERSION="${JADX_VERSION}" \
    JADX_ZIP_SHA256="${JADX_ZIP_SHA256}"

COPY --from=jdk /opt/java/openjdk /opt/java/openjdk

ENV JAVA_HOME="/opt/java/openjdk" \
    PATH="/opt/java/openjdk/bin:${PATH}"

COPY docker/install_tools.py /tmp/install_tools.py

RUN python3 /tmp/install_tools.py ghidra
RUN chmod +x /opt/ghidra/support/analyzeHeadless \
    /opt/ghidra/support/launch.sh \
    /opt/ghidra/Ghidra/Features/Decompiler/os/linux_x86_64/decompile

RUN python3 /tmp/install_tools.py jadx && rm /tmp/install_tools.py
RUN chmod +x /opt/jadx/bin/jadx /opt/jadx/bin/jadx-gui || true

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
COPY ghidra_scripts ./ghidra_scripts
COPY schemas ./schemas

RUN pip install --no-cache-dir .
RUN mkdir -p /home/app /input /output && chown -R 10001:0 /home/app /app /output

ENV PATH="/opt/ghidra/support:/opt/jadx/bin:${PATH}" \
    GHIDRA_HOME="/opt/ghidra" \
    GHIDRA_VERSION="${GHIDRA_VERSION}" \
    JADX_HOME="/opt/jadx" \
    JADX_VERSION="${JADX_VERSION}" \
    DECOMP_MCP_EXECUTION_MODE="direct" \
    DECOMP_MCP_INPUT_ROOT="/input" \
    DECOMP_MCP_OUTPUT_ROOT="/output" \
    DECOMP_MCP_GHIDRA_SCRIPT_DIR="/app/ghidra_scripts" \
    HOME="/home/app"

USER 10001
ENTRYPOINT ["decomp-mcp"]
