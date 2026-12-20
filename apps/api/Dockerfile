FROM python:3.12-slim

WORKDIR /workspace

COPY libs /workspace/libs
COPY apps/api /workspace/apps/api

RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir \
        -e /workspace/libs/trace_domain \
        -e /workspace/libs/trace_scoring \
        -e /workspace/libs/trace_evidence \
        -e /workspace/apps/api \
        pytest pytest-asyncio

WORKDIR /workspace/apps/api

EXPOSE 8000

CMD ["uvicorn", "trace_api.main:app", "--host", "0.0.0.0", "--port", "8000"]
