# Refresh the local qualification image without rebuilding the browser/office toolchain.
ARG BASE=trace-b4-release:local
FROM ${BASE}
COPY libs/trace_connectors/pyproject.toml /workspace/libs/trace_connectors/
COPY libs/trace_connectors/src /workspace/libs/trace_connectors/src
RUN pip install --no-cache-dir --no-deps -e /workspace/libs/trace_connectors && \
    python -c "from trace_connectors import discover_connectors; assert {'mock_blacklist','mock_domain_intel'} <= discover_connectors().keys()"
COPY libs/ /workspace/libs/
COPY apps/api/src /workspace/apps/api/src
COPY apps/api/tests /workspace/apps/api/tests
COPY apps/worker-core/src /workspace/apps/worker-core/src
COPY apps/worker-enclave/src /workspace/apps/worker-enclave/src
COPY config/ /workspace/config/
RUN install -d -o 1000 -g 1000 /var/lib/trace/connectors
RUN (getent passwd 1000 || useradd --uid 1000 --create-home trace) && \
    install -d -o 1000 -g 1000 /home/trace
