# Fast, isolated performance comparison on the existing production dependency set.
FROM trace-api:production-candidate
COPY apps/api/src/trace_api/services/ingest_service.py /workspace/apps/api/src/trace_api/services/
COPY apps/api/src/trace_api/routes/verification_notices.py /workspace/apps/api/src/trace_api/routes/
