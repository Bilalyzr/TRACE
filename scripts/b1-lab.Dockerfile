# Disposable verifier. Only the tooling build needs a connected builder.
FROM ghcr.io/sigstore/cosign/cosign@sha256:c77247c92f4dfea851c70555738226498393e34e2f9ca83cb959e51c230e4ad7 AS signer
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
RUN apt-get update && apt-get install -y --no-install-recommends skopeo \
    && rm -rf /var/lib/apt/lists/*
COPY --from=signer /ko-app/cosign /usr/local/bin/cosign
RUN cosign version && skopeo --version
