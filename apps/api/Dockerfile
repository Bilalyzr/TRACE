FROM python:3.12-slim

WORKDIR /workspace

RUN apt-get update && apt-get install -y --no-install-recommends \
        tesseract-ocr \
        tesseract-ocr-eng \
        tesseract-ocr-tam \
        libzbar0 \
        libreoffice-writer \
        poppler-utils \
        fonts-noto-core \
        fonts-lohit-taml \
    && rm -rf /var/lib/apt/lists/*

COPY libs /workspace/libs
COPY apps/worker-core /workspace/apps/worker-core
COPY apps/api /workspace/apps/api
COPY config /workspace/config
COPY models /workspace/models
COPY eval /workspace/eval

ENV PYTHONPATH=/workspace

RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir boto3==1.37.38 \
        -e /workspace/libs/trace_domain \
        -e /workspace/libs/trace_extract \
        -e /workspace/libs/trace_scoring \
        -e /workspace/libs/trace_evidence \
        -e /workspace/libs/trace_agents \
        -e /workspace/libs/trace_connectors \
        -e /workspace/libs/trace_graph \
        -e /workspace/apps/worker-core \
        -e /workspace/apps/api \
        pytest pytest-asyncio xlsxwriter

WORKDIR /workspace/apps/api

RUN groupadd --gid 1000 trace \
    && useradd --uid 1000 --gid 1000 --create-home --shell /usr/sbin/nologin trace \
    && mkdir -p /var/lib/trace/connectors /var/lib/trace/evidence \
    && chown -R trace:trace /workspace /var/lib/trace

USER trace

EXPOSE 8000

CMD ["uvicorn", "trace_api.main:app", "--host", "0.0.0.0", "--port", "8000"]
