# Local recovery acceptance image. Production continues to use its pinned operator image.
FROM pgvector/pgvector:pg16
RUN apt-get update \
    && apt-get install -y --no-install-recommends pgbackrest restic \
    && rm -rf /var/lib/apt/lists/*
