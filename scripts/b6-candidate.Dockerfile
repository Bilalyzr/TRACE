# Include working-tree sources on the cached production dependency sets.
FROM trace-worker-enclave:production-candidate AS enclave
COPY libs /workspace/libs
COPY apps/worker-enclave/src /workspace/apps/worker-enclave/src

FROM trace-api:production-candidate AS api
COPY libs /workspace/libs
COPY apps/api/src /workspace/apps/api/src
COPY apps/api/db /workspace/apps/api/db
COPY apps/worker-core/src /workspace/apps/worker-core/src
COPY config /workspace/config
