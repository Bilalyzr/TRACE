FROM python:3.12-slim

WORKDIR /workspace

RUN apt-get update && apt-get install -y --no-install-recommends \
        libatomic1 \
    && rm -rf /var/lib/apt/lists/*

COPY libs /workspace/libs
COPY apps/worker-enclave /workspace/apps/worker-enclave
COPY config /workspace/config
COPY policies /workspace/policies

RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir boto3==1.37.38 \
        -e /workspace/libs/trace_domain \
        -e /workspace/libs/trace_extract \
        -e /workspace/libs/trace_evidence \
        -e /workspace/libs/trace_agents \
        -e /workspace/libs/trace_connectors \
        -e /workspace/apps/worker-enclave \
        pytest pytest-asyncio

RUN playwright install --with-deps chromium

WORKDIR /workspace/apps/worker-enclave

CMD ["python", "-c", "import time; print('worker-enclave ready'); time.sleep(86400)"]
