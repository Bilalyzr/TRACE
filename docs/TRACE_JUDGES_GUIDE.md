# TRACE | From complaint to reassessment

**Five-minute presentation · synthetic cases only · local Docker Desktop**

Open [the offline walkthrough](TRACE_DEMO.html) in a browser and press F11. Use **← / →** or Back and Next. Scroll inside each screen and click once to zoom, again to restore. The screens are a replay from the browser test. The captions summarize additional checks made through the API, workers and database. The screens contain synthetic identifiers. Keep them inside the demo and never contact a displayed address.

## Present in five minutes

| Time | Show and do | Say |
| --- | --- | --- |
| 0:00–0:25 | Start on screen 1. | “An investigator has three complaints. Two may be connected. One page has disappeared. How can we follow the evidence without treating missing information as proof?” |
| 0:25–1:00 | **1 · Intake.** Point to the CSV mapping. Identify SYN-001 as the lead case, SYN-002 as the unavailable page and SYN-003 as the peer. | “An analyst submits one batch. The workers collect from a controlled local range. All three reach review. The missing page gets an unavailable result, no evidence and no risk percentage. At this point, all three requests for drafts are blocked.” |
| 1:00–1:55 | **2 · Graph.** Scroll to the expanded payment relation and its two capture references. | “The supervisor is using Tamil. These two separately captured pages share a payment address. We checked this connection against the database and API and verified both signed manifests. The address gives us a lead. We still need a person to assess it.” |
| 1:55–2:55 | **3 · Review.** Scroll through SYN-001, the Section C details, preview and supervisor remarks. | “The supervisor reviews the captured evidence and classifies the case. The test simulates the supervisor submitting that decision. Only then can the analyst generate English DOCX and PDF drafts. TRACE keeps the same assessment and capture. The downloads matched the recorded hashes and file headers. No notice was sent.” |
| 2:55–3:55 | **4 · Monitoring.** Point to the old and new payment identifiers. | “We changed the payment address in the fixture and advanced the next scheduled check. One change alert survived a reload. The replacement capture verified, the obsolete link disappeared from storage and the API, and the case required reassessment.” |
| 3:55–4:30 | **5 · Run evidence.** Point to the UTC time, original, peer and replacement hashes, then the document hashes. | “These are the fingerprints from this run. We also tested a connector setting change and rollback. The lab was disposable, and this summary is unsigned.” |
| 4:30–5:00 | Return to the monitoring screen. | “The investigator can see what was observed, why two cases were linked and when that link stopped being supported. The decision stays with a human.” |

**If given 90 seconds**, show intake for 15 seconds, the shared relation for 25, the verification gate for 25 and the changed address for 25. Leave the evidence page for questions.

## Questions judges may ask

- **How did you prove the review gate?** The analyst received HTTP 409 on all three early draft attempts. The action and document tables were empty. After verification, SYN-001 returned HTTP 201 and the downloads returned HTTP 200. The demo stops at drafting and does not exercise legal dispatch approval.
- **Is the graph preloaded?** The workers produced the relation. The test matched both endpoints to their captures and checked that the old edge disappeared after rotation. This run covers one relation type.
- **What scale have you tested?** In a [separate B6 rehearsal](TRACE_RELEASE_QUALIFICATION.md#b6-hackathon-rehearsal), 10,000 rows took 18.625 seconds to upload. Ten workers completed 50 captures while 20 simulated users made 6,367 successful reads. English and Tamil header groups had 115.91 and 116.95 ms p95 API latency. These are local results, excluding browser rendering.
- **How complete is this demonstration?** It counts 24 output labels and checks the case binding. It does not validate every field value or parse document contents. The bilingual screens and English downloads are separate checks. A signed worker result does not certify a release image. Representative Linux testing with signed images is pending.

## Operator runbook

1. Rehearse before judging. Keep a copy of the last successful HTML on the presentation laptop. The file is self-contained. Disconnect from the network and try all five screens. Avoid projecting terminal logs, login forms or credentials.
2. To regenerate, use the prepared Windows workspace with Docker Desktop running, the repository virtual environment, Node dependencies, Playwright Chromium and cached lab images. Allow several minutes. Leave loopback port 4187 free. Run from the repository root in a fresh PowerShell window.

```powershell
docker info --format '{{.OperatingSystem}}'
docker image inspect trace-api:b6-local trace-worker-enclave:b6-local --format '{{.Id}}'
$env:TRACE_PRODUCTION_IMAGES='1'
$env:TRACE_REGISTERED_DEMO='1'
.\.venv\Scripts\python.exe -X utf8 -B scripts/registered_lab.py
if ($LASTEXITCODE -ne 0) { throw 'Demo failed. Do not describe a previous replay as fresh.' }
Start-Process .\docs\TRACE_DEMO.html
```

3. The [lab](../scripts/registered_lab.py) starts disposable services including PostgreSQL, Keycloak, OPA, Temporal, JetStream, a guarded synthetic origin and single-host Ceph. The [browser scenario](../apps/web/live/registered.spec.ts) supplies its own CSV and test identities. No manual upload, real complaint or external target is needed. The production flag selects packaged images. Demo mode selects the local B6 tags.
4. Wait for both browser tests and **Offline synthetic demo saved**. Confirm the UTC time and image IDs on screen 5. The lab tears down automatically. There is no persistent dashboard on port 4187 afterward. Demo mode leaves the previous release evidence JSON alone.
5. If Docker is paused, resume it. If an image is absent, restore the prepared local cache. If the port is busy, close your own earlier preview. If any check fails, use the saved replay and disclose its timestamp. Keep the safety checks enabled.
