# Test-only image with real LibreOffice/Tesseract from the API base and the remaining test dependencies.
FROM trace-b4-rgw-client:local
COPY --from=enclave pyproject.toml /workspace/apps/worker-enclave/pyproject.toml
COPY --from=enclave src /workspace/apps/worker-enclave/src
COPY --from=scam pyproject.toml /workspace/scam-range/pyproject.toml
COPY --from=scam src /workspace/scam-range/src
RUN pip install --no-cache-dir \
    -e /workspace/apps/worker-enclave \
    -e /workspace/scam-range \
    pytest-cov hypothesis pymisp==2.5.34.4
RUN apt-get update && apt-get install -y --no-install-recommends fonts-dejavu-core poppler-utils \
    && rm -rf /var/lib/apt/lists/* \
    && playwright install --with-deps chromium
