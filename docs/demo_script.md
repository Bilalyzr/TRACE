# TRACE synthetic demonstration

Use an empty disposable database, synthetic identities and a lab-only network. No notices are sent. Record each HTTP status, job ID, capture hash and UTC timestamp. Stop at the first failed checkpoint. A queued job is not proof of a capture.

## Preflight

1. Provision [B6 acceptance storage and signers](phase10_b6.md) first. Use a Linux Docker host with registered runsc, current local ClamAV signatures, preloaded TRACE images and an isolated Compose project. Provision distinct analyst, supervisor verifier, legal reviewer and auditor accounts with matching unit and district and TOTP. Set a dedicated env file and volumes. Use a separate host if the fixed Compose ports are occupied.
2. From the repository root run the following with the deployment secrets supplied outside Git.

~~~bash
set -euo pipefail
dc() { docker compose -p trace-demo --env-file "$DEMO_ENV" -f deploy/compose/docker-compose.yml -f deploy/compose/b6-acceptance.yml "$@"; }
docker info --format '{{json .Runtimes}}' | jq -e 'has("runsc")'
dc config -q
dc up -d --pull never --no-build
dc ps
dc exec -T api alembic upgrade head
bash scripts/check_district_sandbox.sh
~~~

3. Require API health with DB and OPA healthy, an active Temporal poller, signed NATS keys and a working isolated model endpoint. Check no direct collector egress. The lab origin is `http://scam-range.test:8099` from the enclave. Use an authenticated web client configured for the API or a trusted internal API origin in `API`. Do not use live complaint data or external URLs.

## Walkthrough

1. Generate the following UTF-8 CSV as `demo.csv`. Use fresh IDs for repeat runs.

~~~csv
Complaint ID,Crime Additional Information,Suspect Details,Complainant Mobile
DEMO-001,Payment QR request,http://scam-range.test:8099/sites/06-upi-qr,+919999900001
DEMO-002,Investment offer A,http://scam-range.test:8099/sites/14-cluster-a,+919999900002
DEMO-003,Investment offer B,http://scam-range.test:8099/sites/14-cluster-b,+919999900003
DEMO-004,Investment offer C,http://scam-range.test:8099/sites/14-cluster-c,+919999900004
~~~

2. As analyst upload with `curl -fsS -H "Authorization: Bearer $ANALYST" -F file=@demo.csv "$API/v1/ingest/batches"`. Review the NCRP profile and confirm mapping by resubmitting with `-F confirm_schema=true -F profile_id=ncrp_standard`. Check the batch endpoint, four accepted records and zero victim phones in the indicator list. Reupload unchanged and verify deduplication.
3. Follow the four indicator IDs into Temporal. Require automatically started IndicatorWorkflow runs and signed collect.request/result and enrich.request/result pairs with no complaint body. Observe persisted observation, capture, artifact and assessment rows. A manual lookup may help diagnose a missing workflow but cannot count as automated ingestion.
4. Open the workbench for DEMO-001. Show both profiles, DOM, HAR, WARC, QR payload, PSP mapping, Tamil and English OCR spans and the matching screenshot. Compare the payment percentage with overall risk. Verify the capture using `GET /v1/evidence/{capture}/verify`. Stop if evidence is simulated or explanations are missing.
5. Open `GET /v1/indicators/{id}/graph` for DEMO-002. Identify the shared merchant/VPA or favicon across A, B and C. Confirm the exact evidence and weak links separately. A shared hosting IP alone cannot justify a cluster.
6. Analyst reviews the flags and refers the case. Attempt drafting while pending and expect 409. The authorized verifier posts `{"assessment_id":"<id>","decision":"confirmed","remarks":"Synthetic QR and capture reviewed"}` to `/v1/verifications`. Confirm the workflow resumes. Demonstrate a whitelist conflict on a separate lab case and expect 403 without an independent override.
7. POST `{"language":"both","include_bsa_certificate":true,"justification_facts":"Synthetic merchant and payment QR corroborated by captured evidence."}` to `/v1/actions/{indicator_id}/notice`. Verify complaint references, all twenty populated fields, Tamil glyphs, evidence hashes, bilingual Section 79(3)(b) documents and BSA certificate. The verifier must fail self-approval. A distinct legal reviewer signs in again with TOTP, then posts `{"final_remarks":"Synthetic review complete"}` to `/v1/actions/{action_id}/approve`. Compare draft and approved version hashes via the document endpoint. Never transmit the notice.
8. In a disposable lab copy change only the cluster A payment handle, redeploy that lab service and wait for the next scheduled monitor run. Compare old/new evidence hashes and the structured payment diff. Show the linked alert at `GET /v1/alerts`, acknowledge it and retain the original capture. Restore the lab fixture. An ad-hoc recollection alone does not verify the schedule.
9. As auditor query `/v1/audit`, `/v1/audit/verify-chain` and the capture verification endpoint. Confirm the chain and actor separation. Record elapsed time and failed checkpoints. Shut down only this project with `dc down` and retain evidence according to the drill policy.

**Required check.** Inspect the operation IDs returned by the batch endpoint and the signed jobs at GET /v1/indicators/{id}/operations. Stop if the core worker cannot verify the acceptance bucket or an operation fails.
